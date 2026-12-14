// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::custom_roles::{self, RoleDraft};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::store::organisation_tests::FIXTURE_ID as DEFAULT_TENANT;
use crate::store::{AppState, StorageBackend};

fn app() -> AppState {
    AppState::init(StorageBackend::Memory, false).unwrap()
}

fn caller(roles: &[&str], step_up: bool) -> AuthContext {
    AuthContext {
        principal_id: "acc_owner".into(),
        tenant_id: DEFAULT_TENANT.into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: roles.iter().map(ToString::to_string).collect(),
        token_scopes: None,
        sponsor: None,
        confirmation: if step_up {
            ConfirmAssertion::StepUpVerified
        } else {
            ConfirmAssertion::ConfirmedIntent
        },
    }
}

fn draft(id: &str, permissions: &[&str]) -> RoleDraft {
    RoleDraft {
        id: id.into(),
        name: "Role".into(),
        summary: String::new(),
        permissions: permissions.iter().map(ToString::to_string).collect(),
    }
}

async fn role_audit(app: &AppState) -> Vec<(String, String)> {
    app.inner
        .read()
        .await
        .audit
        .iter()
        .filter(|e| e.kind.starts_with("access.role."))
        .map(|e| (e.kind.clone(), e.summary.clone()))
        .collect()
}

#[tokio::test]
async fn no_one_changes_a_role_they_hold() {
    let app = app();
    let owner = caller(&["owner"], true);
    let role = custom_roles::create(&app, &owner, 10, draft("help-desk", &["audit.read"]))
        .await
        .unwrap();
    let holder = caller(&["owner", "help-desk"], true);
    let pre_bound = caller(&["owner", "pre-bound"], true);
    let refusals = [
        custom_roles::update(
            &app,
            &holder,
            draft("help-desk", &["audit.read", "reidentify.approve"]),
            role.version,
        )
        .await
        .map(|_| ()),
        custom_roles::delete(&app, &holder, "help-desk").await,
        custom_roles::create(&app, &pre_bound, 10, draft("pre-bound", &["audit.read"]))
            .await
            .map(|_| ()),
    ];
    for result in refusals {
        assert_eq!(result.unwrap_err().reason(), "SELF_ROLE_CHANGE_FORBIDDEN");
    }
}

#[tokio::test]
async fn widening_or_granting_what_the_caller_lacks_needs_step_up() {
    let app = app();
    let owner = caller(&["owner"], false);
    custom_roles::create(&app, &owner, 10, draft("reader", &["audit.read"]))
        .await
        .unwrap();
    for (id, permissions) in [
        ("integrator", &["integration.write"][..]),
        ("triage", &["finding.update"][..]),
    ] {
        assert!(
            custom_roles::create(&app, &owner, 10, draft(id, permissions))
                .await
                .is_err(),
            "`{id}` must need step-up"
        );
        custom_roles::create(&app, &caller(&["owner"], true), 10, draft(id, permissions))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn every_role_change_leaves_exactly_one_audit_record() {
    let app = app();
    let owner = caller(&["owner"], true);
    let created = custom_roles::create(&app, &owner, 10, draft("help-desk", &["audit.read"]))
        .await
        .unwrap();
    assert_eq!(role_audit(&app).await.len(), 1);
    custom_roles::update(
        &app,
        &owner,
        draft("help-desk", &["audit.read", "integration.write"]),
        created.version,
    )
    .await
    .unwrap();
    custom_roles::delete(&app, &owner, "help-desk")
        .await
        .unwrap();
    let records = role_audit(&app).await;
    let kinds: Vec<&str> = records.iter().map(|(kind, _)| kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "access.role.deleted",
            "access.role.updated",
            "access.role.created"
        ]
    );
    let (_, updated) = &records[1];
    assert!(
        updated.contains("widening: yes (integration.write)"),
        "{updated}"
    );
    assert!(updated.contains("sha256:"), "{updated}");
    let (_, deleted) = &records[0];
    assert!(deleted.contains("-> none; widening: no"), "{deleted}");

    assert!(
        custom_roles::delete(&app, &owner, "help-desk")
            .await
            .is_err(),
        "a refused change writes no record"
    );
    assert_eq!(role_audit(&app).await.len(), 3);
}

#[tokio::test]
async fn a_role_record_names_its_organisation_realm_and_actor_kind() {
    let app = app();
    let owner = caller(&["owner"], true);
    custom_roles::create(&app, &owner, 10, draft("help-desk", &["audit.read"]))
        .await
        .unwrap();
    let data = app.inner.read().await;
    let record = data
        .audit
        .iter()
        .find(|e| e.kind == "access.role.created")
        .unwrap();
    assert_eq!(
        record.target,
        format!("org/{DEFAULT_TENANT}/role/help-desk")
    );
    assert!(
        record
            .summary
            .ends_with("realm: organisation; actor kind: human"),
        "{}",
        record.summary
    );
}

#[tokio::test]
async fn another_organisation_cannot_write_roles_into_this_store() {
    let app = app();
    let other = AuthContext {
        tenant_id: "org-other".into(),
        ..caller(&["owner"], true)
    };
    let created = custom_roles::create(&app, &other, 10, draft("help-desk", &["audit.read"])).await;
    assert!(created.is_err());
    assert!(custom_roles::list(&app.kv, "org-other").unwrap().is_empty());
    assert!(role_audit(&app).await.is_empty());
}
