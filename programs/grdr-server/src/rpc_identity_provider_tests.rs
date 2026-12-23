// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Identity provider connections end to end through the console router: a provisioning
//! credential signs in to SCIM and nowhere else, the console token signs in to SCIM nowhere,
//! rotating or revoking one connection leaves every other connection and person alone, and every
//! SCIM write names the connection that made it.

use jiff::{SignedDuration, Timestamp};

use super::*;

const CONNECTIONS: &str = "/grdr.api.tenancy.v1alpha1.IdentityProviderService";
const USERS_LIST: &str = "/grdr.api.tenancy.v1alpha1.UserService/ListUsers";
const ADMIN_TOK: &str = SECOND_ADMIN_TOK;
const SCIM_USERS: &str = "/scim/v2/Users";
const SECONDS_PER_DAY: i64 = 86_400;

struct Connection {
    id: String,
    credential: String,
}

async fn create_named(app: &Router, name: &str, ttl_days: u32) -> Reply {
    call(
        app,
        ADMIN_TOK,
        &format!("{CONNECTIONS}/CreateIdentityProvider"),
        json!({"name": name, "kind": "scim", "credentialTtlDays": ttl_days}),
        &[],
    )
    .await
}

async fn create(app: &Router, name: &str) -> Connection {
    let reply = create_named(app, name, 0).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    Connection {
        id: reply.body["provider"]["id"].as_str().unwrap().to_owned(),
        credential: reply.body["plaintextCredential"]
            .as_str()
            .unwrap()
            .to_owned(),
    }
}

async fn manage(app: &Router, method: &str, id: &str) -> Reply {
    call(
        app,
        ADMIN_TOK,
        &format!("{CONNECTIONS}/{method}"),
        json!({"id": id}),
        &[],
    )
    .await
}

async fn list(app: &Router) -> Value {
    let reply = call(
        app,
        ADMIN_TOK,
        &format!("{CONNECTIONS}/ListIdentityProviders"),
        json!({}),
        &[],
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    reply.body
}

async fn scim_status(app: &Router, token: &str, method: &str, path: &str) -> StatusCode {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/scim+json")
        .body(Body::from(
            json!({"userName": format!("{}@acme.example", uuid::Uuid::now_v7().simple())})
                .to_string(),
        ))
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

fn set_clock(state: &AppState, seconds_from_now: i64) {
    let at = Timestamp::now()
        .checked_add(SignedDuration::from_secs(seconds_from_now))
        .unwrap();
    state.kv.set_trusted_clock_for_test(Some(at));
}

#[tokio::test]
async fn a_provisioning_credential_signs_in_to_scim_and_nowhere_else() {
    let (_state, app) = app();
    let okta = create(&app, "Okta").await;
    assert!(
        okta.credential.starts_with("grdr_scim_"),
        "a credential names what it is for"
    );

    assert_eq!(
        scim_status(&app, &okta.credential, "GET", SCIM_USERS).await,
        StatusCode::OK
    );
    assert_eq!(
        scim_status(&app, &okta.credential, "POST", SCIM_USERS).await,
        StatusCode::CREATED
    );

    for (method, path) in [
        ("POST", USERS_LIST),
        ("GET", "/oauth2/status-list"),
        ("GET", "/v1/overview"),
    ] {
        assert_eq!(
            scim_status(&app, &okta.credential, method, path).await,
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
    }
}

#[tokio::test]
async fn a_credential_is_shown_once_and_never_listed() {
    let (_state, app) = app();
    let okta = create(&app, "Okta").await;
    let listed = list(&app).await;
    assert!(
        !listed.to_string().contains(&okta.credential),
        "the list must not carry the credential"
    );
    let entry = &listed["providers"][0];
    assert_eq!(entry["id"], okta.id);
    assert_eq!(entry["state"], "active");
    assert_eq!(entry["lastUsedAt"].as_str().unwrap_or_default(), "");
    assert!(
        okta.credential
            .starts_with(entry["credentialPreview"].as_str().unwrap())
    );
    assert_eq!(listed["scimBasePath"], "/scim/v2");
}

#[tokio::test]
async fn the_console_token_is_refused_on_scim() {
    let (_state, app) = app();
    for token in [CONSOLE_TOK, ADMIN_TOK, ALPHA_TOK, "contract-operator-token"] {
        for (method, path) in [("GET", SCIM_USERS), ("POST", SCIM_USERS)] {
            assert_eq!(
                scim_status(&app, token, method, path).await,
                StatusCode::UNAUTHORIZED,
                "{method} {path}"
            );
        }
    }
}

#[tokio::test]
async fn rotating_one_connection_leaves_the_others_and_the_console_working() {
    let (state, app) = app();
    let okta = create(&app, "Okta").await;
    let entra = create(&app, "Entra").await;

    let rotated = manage(&app, "RotateIdentityProviderCredential", &okta.id).await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    let fresh = rotated.body["plaintextCredential"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(fresh != okta.credential);
    assert!(
        rotated.body["provider"]["previousCredentialExpiresAt"]
            .as_str()
            .is_some_and(|end| !end.is_empty()),
        "the previous credential's end is shown"
    );

    for token in [&okta.credential, &fresh, &entra.credential] {
        assert_eq!(
            scim_status(&app, token, "GET", SCIM_USERS).await,
            StatusCode::OK,
            "during the overlap every credential works"
        );
    }
    let console = call(&app, ADMIN_TOK, USERS_LIST, json!({}), &[]).await;
    assert_eq!(console.status, StatusCode::OK, "{}", console.body);

    let overlap = i64::from(
        state
            .limits
            .server
            .tenancy
            .identity_provider_rotation_overlap_secs,
    );
    set_clock(&state, overlap + 1);
    assert_eq!(
        scim_status(&app, &okta.credential, "GET", SCIM_USERS).await,
        StatusCode::UNAUTHORIZED,
        "the previous credential ends with the overlap"
    );
    assert_eq!(
        scim_status(&app, &fresh, "GET", SCIM_USERS).await,
        StatusCode::OK
    );
    assert_eq!(
        scim_status(&app, &entra.credential, "GET", SCIM_USERS).await,
        StatusCode::OK
    );
    let console = call(&app, ADMIN_TOK, USERS_LIST, json!({}), &[]).await;
    assert_eq!(console.status, StatusCode::OK, "{}", console.body);
}

#[tokio::test]
async fn revoking_a_connection_ends_every_credential_it_holds_at_once() {
    let (_state, app) = app();
    let okta = create(&app, "Okta").await;
    let entra = create(&app, "Entra").await;
    let rotated = manage(&app, "RotateIdentityProviderCredential", &okta.id).await;
    let fresh = rotated.body["plaintextCredential"]
        .as_str()
        .unwrap()
        .to_owned();

    let revoked = manage(&app, "RevokeIdentityProvider", &okta.id).await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
    assert_eq!(revoked.body["provider"]["state"], "revoked");
    for token in [&okta.credential, &fresh] {
        assert_eq!(
            scim_status(&app, token, "GET", SCIM_USERS).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        scim_status(&app, &entra.credential, "GET", SCIM_USERS).await,
        StatusCode::OK
    );

    let again = manage(&app, "RotateIdentityProviderCredential", &okta.id).await;
    assert_ne!(
        again.status,
        StatusCode::OK,
        "a revoked connection cannot rotate"
    );
}

#[tokio::test]
async fn only_a_revoked_connection_is_deleted() {
    let (_state, app) = app();
    let okta = create(&app, "Okta").await;
    let early = manage(&app, "DeleteIdentityProvider", &okta.id).await;
    assert_ne!(early.status, StatusCode::OK, "{}", early.body);
    assert_eq!(list(&app).await["providers"].as_array().unwrap().len(), 1);

    manage(&app, "RevokeIdentityProvider", &okta.id).await;
    let deleted = manage(&app, "DeleteIdentityProvider", &okta.id).await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.body);
    assert!(list(&app).await["providers"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_credential_stops_working_when_it_expires() {
    let (state, app) = app();
    let created = create_named(&app, "Okta", 1).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    let credential = created.body["plaintextCredential"].as_str().unwrap();
    assert!(
        created.body["provider"]["credentialExpiresAt"]
            .as_str()
            .is_some_and(|end| !end.is_empty())
    );
    assert_eq!(
        scim_status(&app, credential, "GET", SCIM_USERS).await,
        StatusCode::OK
    );
    set_clock(&state, 2 * SECONDS_PER_DAY);
    assert_eq!(
        scim_status(&app, credential, "GET", SCIM_USERS).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn scim_audit_entries_name_the_connection() {
    let (state, app) = app();
    let okta = create(&app, "Okta").await;
    assert_eq!(
        scim_status(&app, &okta.credential, "POST", SCIM_USERS).await,
        StatusCode::CREATED
    );
    let audit = state.inner.read().await.audit.clone();
    let write = audit
        .iter()
        .find(|entry| entry.kind == "scim.user.provisioned")
        .expect("the SCIM write is audited");
    assert_eq!(write.actor, okta.id);
    let created = audit
        .iter()
        .find(|entry| entry.kind == "federation.idp_connection.created")
        .expect("the connection's creation is audited");
    assert_eq!(created.actor, "second@default.example");
    assert!(
        audit
            .iter()
            .all(|entry| !entry.summary.contains(&okta.credential)),
        "no audit record carries the credential"
    );
}

#[tokio::test]
async fn the_last_use_is_shown_and_written_at_most_once_a_window() {
    let (state, app) = app();
    let okta = create(&app, "Okta").await;
    scim_status(&app, &okta.credential, "GET", SCIM_USERS).await;
    let first = list(&app).await["providers"][0]["lastUsedAt"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!first.is_empty(), "a sign-in is shown as the last use");

    scim_status(&app, &okta.credential, "GET", SCIM_USERS).await;
    assert_eq!(
        list(&app).await["providers"][0]["lastUsedAt"],
        first,
        "a second request in the same window writes nothing"
    );

    let window = i64::from(state.limits.server.tenancy.identity_provider_last_used_secs);
    set_clock(&state, window + 1);
    scim_status(&app, &okta.credential, "GET", SCIM_USERS).await;
    assert_ne!(list(&app).await["providers"][0]["lastUsedAt"], first);
}

#[tokio::test]
async fn a_connection_needs_a_name_a_known_kind_and_a_bounded_credential_life() {
    let (state, app) = app();
    let limits = &state.limits.server.tenancy;
    let bad = [
        json!({"name": "  ", "kind": "scim"}),
        json!({"name": "Okta", "kind": "ldap"}),
        json!({"name": "x".repeat(usize::try_from(limits.identity_provider_name_max_chars).unwrap() + 1), "kind": "scim"}),
        json!({"name": "Okta", "kind": "scim", "credentialTtlDays": limits.identity_provider_credential_max_days + 1}),
    ];
    for body in bad {
        let reply = call(
            &app,
            ADMIN_TOK,
            &format!("{CONNECTIONS}/CreateIdentityProvider"),
            body.clone(),
            &[],
        )
        .await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{body}: {}",
            reply.body
        );
    }
}

#[tokio::test]
async fn only_a_caller_with_the_permission_in_the_organisation_manages_connections() {
    let (_state, app) = app();
    let okta = create(&app, "Okta").await;
    for method in [
        "CreateIdentityProvider",
        "RotateIdentityProviderCredential",
        "RevokeIdentityProvider",
        "DeleteIdentityProvider",
    ] {
        let reply = call(
            &app,
            &okta.credential,
            &format!("{CONNECTIONS}/{method}"),
            json!({"id": okta.id, "name": "x", "kind": "scim"}),
            &[],
        )
        .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method}");
    }
    let other_org = call(
        &app,
        BETA_TOK,
        &format!("{CONNECTIONS}/RevokeIdentityProvider"),
        json!({"id": okta.id}),
        &[],
    )
    .await;
    assert_ne!(other_org.status, StatusCode::OK, "{}", other_org.body);
    assert_eq!(
        scim_status(&app, &okta.credential, "GET", SCIM_USERS).await,
        StatusCode::OK,
        "another organisation's administrator cannot revoke it"
    );
}
