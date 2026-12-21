// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::http::HeaderMap;
use grdr_crypto::sha256_hex;

use super::service_account_token::{self as token, TOKEN_INDEX};
use super::service_accounts::{self, AccountDraft};
use super::{Target, decide};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::store::organisation_tests::FIXTURE_ID as DEFAULT_TENANT;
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
    assert!(
        records[0].summary.contains("-> none;"),
        "{}",
        records[0].summary
    );
    assert!(
        records[2].summary.contains("(\"nightly export\")"),
        "{}",
        records[2].summary
    );
    assert!(
        records[2].summary.contains("preview grdr_sk_"),
        "{}",
        records[2].summary
    );
    assert_eq!(
        records[2].target,
        format!("org/{DEFAULT_TENANT}/service-account/{id}")
    );
    assert!(updated.version > issued.account.version);
}

#[tokio::test]
async fn rotate_token_enforces_authority_self_guard_step_up_and_version_atomicity() {
    let app = app();
    let issued = service_accounts::create(&app, &owner(true), draft(&["owner"]))
        .await
        .unwrap();
    let id = issued.account.value.id.clone();
    let old_secret = issued.token.to_string();

    let no_step_up =
        service_accounts::rotate_token(&app, &owner(false), &id, 0, issued.account.version).await;
    assert!(no_step_up.is_err());

    let low_priv = AuthContext {
        roles: vec!["auditor".into()],
        ..owner(false)
    };
    let denied_low =
        service_accounts::rotate_token(&app, &low_priv, &id, 0, issued.account.version).await;
    assert!(denied_low.is_err());

    let itself = AuthContext {
        principal_id: id.clone(),
        kind: PrincipalKind::ServiceAccount,
        roles: vec!["owner".into()],
        ..owner(true)
    };
    let self_rot =
        service_accounts::rotate_token(&app, &itself, &id, 0, issued.account.version).await;
    assert_eq!(
        self_rot.err().unwrap().reason(),
        "SELF_BINDING_CHANGE_FORBIDDEN"
    );

    let stale = service_accounts::rotate_token(
        &app,
        &owner(true),
        &id,
        0,
        issued.account.version.saturating_add(9),
    )
    .await;
    assert!(stale.is_err());
    let index_entries = app.kv.list::<serde_json::Value>(TOKEN_INDEX, "").unwrap();
    assert_eq!(index_entries.len(), 1);
    assert!(token::authenticate(&app.kv, &old_secret, &HeaderMap::new()).is_some());

    let rotated =
        service_accounts::rotate_token(&app, &owner(true), &id, 10, issued.account.version)
            .await
            .unwrap();
    let new_secret = rotated.token.to_string();
    assert!(token::authenticate(&app.kv, &old_secret, &HeaderMap::new()).is_none());
    assert!(token::authenticate(&app.kv, &new_secret, &HeaderMap::new()).is_some());
    assert_eq!(
        app.kv
            .list::<serde_json::Value>(TOKEN_INDEX, "")
            .unwrap()
            .len(),
        1
    );

    let data = app.inner.read().await;
    let rot_audit = data
        .audit
        .iter()
        .find(|e| e.kind == "access.service_account.token_rotated")
        .unwrap();
    assert!(
        rot_audit.summary.contains("authorised:"),
        "{}",
        rot_audit.summary
    );
    assert!(
        rot_audit.summary.contains("widening: yes ("),
        "{}",
        rot_audit.summary
    );
    assert!(
        rot_audit.summary.contains("token expires ") && rot_audit.summary.contains(" -> "),
        "{}",
        rot_audit.summary
    );
    assert!(
        rot_audit.summary.contains("preview ") && rot_audit.summary.contains(" -> "),
        "{}",
        rot_audit.summary
    );
    drop(data);

    service_accounts::delete(&app, &owner(true), &id)
        .await
        .unwrap();
    assert!(
        app.kv
            .list::<serde_json::Value>(TOKEN_INDEX, "")
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn mutating_checks_bypass_stale_negative_role_cache() {
    use super::RoleSource;
    use super::custom_roles::{self, CustomRole, RoleDraft};

    let app = app();
    let role_id = "fresh-widener";
    assert!(
        app.custom_role_permissions(DEFAULT_TENANT, role_id)
            .is_none()
    );

    let role = CustomRole {
        id: role_id.into(),
        name: "Fresh Widener".into(),
        summary: "Grants idp.manage".into(),
        permissions: vec!["idp.manage".into()],
    };
    let stored = serde_json::json!({ "record": role });
    app.kv
        .put(
            "access.custom_roles",
            &crate::store::kv::tenant_key(DEFAULT_TENANT, role_id),
            crate::store::kv::Expect::Absent,
            &stored,
        )
        .unwrap();
    assert!(
        app.custom_role_permissions(DEFAULT_TENANT, role_id)
            .is_none()
    );

    let without_step_up = service_accounts::create(&app, &owner(false), draft(&[role_id])).await;
    assert!(without_step_up.is_err());

    let created = service_accounts::create(&app, &owner(true), draft(&[role_id]))
        .await
        .unwrap();
    let roles_counted = service_accounts::bound_roles(&app.kv);
    assert_eq!(
        roles_counted.get(&(DEFAULT_TENANT.to_owned(), role_id.to_owned())),
        Some(&1)
    );
    let updated_role = custom_roles::update(
        &app,
        &owner(true),
        RoleDraft {
            id: role_id.into(),
            name: "Fresh Widener".into(),
            summary: "Now read only".into(),
            permissions: vec!["audit.read".into()],
        },
        1,
    )
    .await
    .unwrap();
    assert_eq!(updated_role.value.permissions, vec!["audit.read"]);
    assert!(created.account.value.id.starts_with("acc_"));
}

#[tokio::test]
async fn agent_lineage_invalid_ids_audit_quoting_and_trusted_clock_are_enforced() {
    let app = app();
    let agent = AuthContext {
        kind: PrincipalKind::AgentSession,
        ..owner(true)
    };
    let denied = service_accounts::create(&app, &agent, draft(&["auditor"])).await;
    assert_eq!(denied.err().unwrap().reason(), "AGENT_LINEAGE_FORBIDDEN");
    assert!(
        service_accounts::get(&app.kv, DEFAULT_TENANT, "not-an-account")
            .unwrap()
            .is_none()
    );
    assert!(
        service_accounts::get(&app.kv, DEFAULT_TENANT, "acc_a/b")
            .unwrap()
            .is_none()
    );

    let t0 = jiff::Timestamp::from_second(1_800_000_000).unwrap();
    app.kv.set_trusted_clock_for_test(Some(t0));
    let issued = service_accounts::create(
        &app,
        &owner(false),
        AccountDraft {
            name: "export \"prod\"; role=owner".into(),
            roles: vec!["auditor".into()],
            ttl_days: 1,
        },
    )
    .await
    .unwrap();
    let secret = issued.token.to_string();
    assert!(token::authenticate(&app.kv, &secret, &HeaderMap::new()).is_some());
    let after_expiry = t0
        .checked_add(jiff::SignedDuration::from_hours(25))
        .unwrap();
    app.kv.set_trusted_clock_for_test(Some(after_expiry));
    assert!(token::authenticate(&app.kv, &secret, &HeaderMap::new()).is_none());

    let data = app.inner.read().await;
    let created = data
        .audit
        .iter()
        .find(|e| e.kind == "access.service_account.created")
        .unwrap();
    assert!(
        created
            .summary
            .contains("(\"export \\\"prod\\\"; role=owner\")"),
        "{}",
        created.summary
    );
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
