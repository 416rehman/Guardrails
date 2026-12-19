// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::http::HeaderMap;
use grdr_crypto::sha256_hex;

use super::service_account_token::{self as token, TOKEN_INDEX};
use super::service_accounts::{self, AccountDraft};
use super::{Target, decide};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalKind};
use crate::store::{AppState, StorageBackend};

fn app() -> AppState {
    AppState::init(StorageBackend::Memory, false).unwrap()
}

fn owner(step_up: bool) -> AuthContext {
    AuthContext {
        principal_id: "acc_owner".into(),
        tenant_id: DEFAULT_TENANT.into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: super::builtin_roles_without_response(),
        token_scopes: None,
        sponsor: None,
        confirmation: if step_up {
            ConfirmAssertion::StepUpVerified
        } else {
            ConfirmAssertion::ConfirmedIntent
        },
    }
}

fn draft(roles: &[&str]) -> AccountDraft {
    AccountDraft {
        name: "nightly export".into(),
        roles: roles.iter().map(ToString::to_string).collect(),
        ttl_days: 0,
    }
}

#[tokio::test]
async fn the_token_is_kept_only_as_a_digest() {
    let app = app();
    let issued = service_accounts::create(&app, &owner(false), draft(&["auditor"]))
        .await
        .unwrap();
    let secret = issued.token.to_string();
    let digest = sha256_hex(secret.as_bytes());
    assert_eq!(issued.account.value.token_sha256, digest);
    let owner_record = token::token_owner(&app.kv, &digest).unwrap().unwrap();
    assert_eq!(owner_record.id, issued.account.value.id);
    assert!(token::token_owner(&app.kv, &secret).unwrap().is_none());
    let stored: String = ["access.service_accounts", TOKEN_INDEX]
        .iter()
        .flat_map(|ns| app.kv.list::<serde_json::Value>(ns, "").unwrap())
        .map(|(key, value)| format!("{key} {}", value.value))
        .collect();
    assert!(!stored.contains(&secret));
}

#[tokio::test]
async fn a_token_decides_as_its_account_with_the_roles_it_holds_now() {
    let app = app();
    let issued = service_accounts::create(&app, &owner(false), draft(&["auditor"]))
        .await
        .unwrap();
    let secret = issued.token.to_string();
    let ctx = token::authenticate(&app.kv, &secret, &HeaderMap::new()).unwrap();
    assert_eq!(ctx.principal_id, issued.account.value.id);
    assert_eq!(ctx.kind, PrincipalKind::ServiceAccount);
    assert!(decide(&app, &ctx, "audit.read", Target::Collection).is_ok());
    assert!(decide(&app, &ctx, "privacy.settings.write", Target::Collection).is_err());

    service_accounts::update(
        &app,
        &owner(false),
        &issued.account.value.id,
        "nightly export",
        &["policy-contributor".to_owned()],
        issued.account.version,
    )
    .await
    .unwrap();
    let after = token::authenticate(&app.kv, &secret, &HeaderMap::new()).unwrap();
    assert!(decide(&app, &after, "audit.read", Target::Collection).is_err());
    assert!(decide(&app, &after, "policy.change.propose", Target::Collection).is_ok());
}

#[tokio::test]
async fn no_one_changes_or_deletes_the_account_they_are_signed_in_as() {
    let app = app();
    let issued = service_accounts::create(&app, &owner(true), draft(&["owner"]))
        .await
        .unwrap();
    let id = issued.account.value.id.clone();
    let itself = AuthContext {
        principal_id: id.clone(),
        kind: PrincipalKind::ServiceAccount,
        roles: vec!["owner".into()],
        ..owner(true)
    };
    let update = service_accounts::update(
        &app,
        &itself,
        &id,
        "nightly export",
        &["owner".to_owned()],
        issued.account.version,
    )
    .await;
    assert_eq!(
        update.unwrap_err().reason(),
        "SELF_BINDING_CHANGE_FORBIDDEN"
    );
    let delete = service_accounts::delete(&app, &itself, &id).await;
    assert_eq!(
        delete.unwrap_err().reason(),
        "SELF_BINDING_CHANGE_FORBIDDEN"
    );
}

#[tokio::test]
async fn a_change_made_from_a_stale_version_is_refused() {
    let app = app();
    let issued = service_accounts::create(&app, &owner(false), draft(&["auditor"]))
        .await
        .unwrap();
    let id = issued.account.value.id.clone();
    let roles = ["auditor".to_owned()];
    service_accounts::update(
        &app,
        &owner(false),
        &id,
        "renamed",
        &roles,
        issued.account.version,
    )
    .await
    .unwrap();
    let stale = service_accounts::update(
        &app,
        &owner(false),
        &id,
        "again",
        &roles,
        issued.account.version,
    )
    .await;
    assert!(stale.is_err());
}

#[tokio::test]
async fn every_change_leaves_one_audit_record_that_names_widening() {
    let app = app();
    let caller = owner(true);
    let issued = service_accounts::create(&app, &caller, draft(&["auditor"]))
        .await
        .unwrap();
    let id = issued.account.value.id.clone();
    let updated = service_accounts::update(
        &app,
        &caller,
        &id,
        "nightly export",
        &["auditor".to_owned(), "owner".to_owned()],
        issued.account.version,
    )
    .await
    .unwrap();
    service_accounts::delete(&app, &caller, &id).await.unwrap();
    let data = app.inner.read().await;
    let records: Vec<_> = data
        .audit
        .iter()
        .filter(|e| e.kind.starts_with("access.service_account."))
        .collect();
    let kinds: Vec<&str> = records.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "access.service_account.deleted",
            "access.service_account.updated",
            "access.service_account.created"
        ]
    );
    assert!(
        records[1].summary.contains("widening: yes (") && records[1].summary.contains("idp.manage"),
        "{}",
        records[1].summary
    );
    assert!(
        records[1]
            .summary
            .contains("realm: organisation; actor kind: human")
    );
    assert_eq!(
        records[2].target,
        format!("org/{DEFAULT_TENANT}/service-account/{id}")
    );
    assert!(updated.version > issued.account.version);
}

#[tokio::test]
async fn another_organisation_cannot_write_accounts_into_this_store() {
    let app = app();
    let other = AuthContext {
        tenant_id: "org-other".into(),
        ..owner(true)
    };
    let created = service_accounts::create(&app, &other, draft(&["auditor"])).await;
    assert!(created.is_err());
    assert!(
        service_accounts::list(&app.kv, "org-other")
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn an_identity_provider_permission_follows_the_roles_the_account_holds() {
    let app = app();
    let issued = service_accounts::create(&app, &owner(true), draft(&["owner"]))
        .await
        .unwrap();
    let secret = issued.token.to_string();
    let manage = |ctx: &AuthContext| decide(&app, ctx, "idp.manage", Target::Collection).is_ok();
    let ctx = token::authenticate(&app.kv, &secret, &HeaderMap::new()).unwrap();
    assert!(manage(&ctx));

    service_accounts::update(
        &app,
        &owner(true),
        &issued.account.value.id,
        "nightly export",
        &["auditor".to_owned()],
        issued.account.version,
    )
    .await
    .unwrap();
    let after = token::authenticate(&app.kv, &secret, &HeaderMap::new()).unwrap();
    assert!(!manage(&after));
    assert!(decide(&app, &after, "idp.read", Target::Collection).is_ok());
}
