// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_schema::access::{Realm, catalogue};

use super::custom_roles::{self, RoleDraft};
use super::*;
use crate::auth::{ConfirmAssertion, DEFAULT_TENANT, PrincipalKind};
use crate::store::{AppState, StorageBackend};

fn ctx(plane: AuthPlane, kind: PrincipalKind, roles: &[&str]) -> AuthContext {
    AuthContext {
        principal_id: "acc_person".into(),
        tenant_id: DEFAULT_TENANT.into(),
        plane,
        kind,
        roles: roles.iter().map(ToString::to_string).collect(),
        token_scopes: Vec::new(),
        confirmation: ConfirmAssertion::None,
    }
}

fn person(roles: &[&str]) -> AuthContext {
    ctx(AuthPlane::Console, PrincipalKind::Person, roles)
}

fn kv() -> DurableKv {
    AppState::init(StorageBackend::Memory, false).unwrap().kv
}

fn forbidden_reason(result: Result<(), Denial>) -> String {
    match result {
        Err(Denial::Forbidden { reason, .. }) => reason,
        other => panic!("expected a base-policy refusal, got {other:?}"),
    }
}

#[test]
fn an_auditor_lists_audit_events_but_cannot_change_privacy_settings() {
    let kv = kv();
    let auditor = person(&["auditor"]);
    let list_audit = grdr_proto::common::find_method(
        "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
    )
    .unwrap()
    .permission;
    let update_privacy = grdr_proto::common::find_method(
        "/grdr.api.tenancy.v1alpha1.UserService/UpdatePrivacyConfig",
    )
    .unwrap()
    .permission;
    assert_eq!(
        decide(&kv, &auditor, list_audit, Target::Collection),
        Ok(())
    );
    assert_eq!(
        decide(&kv, &auditor, update_privacy, Target::Collection),
        Err(Denial::Missing)
    );
    let refused = require(&kv, &auditor, update_privacy).unwrap_err();
    assert_eq!(refused.reason(), "PERMISSION_DENIED");
}

#[test]
fn a_policy_author_cannot_approve_their_own_change() {
    let kv = kv();
    let approver = person(&["policy-approver"]);
    let own = Target::PolicyChange {
        id: "chg_1",
        author: "acc_person",
    };
    assert_eq!(
        forbidden_reason(decide(&kv, &approver, "policy.change.approve", own)),
        "PROPOSER_SELF_APPROVAL_FORBIDDEN"
    );
    let other = Target::PolicyChange {
        id: "chg_1",
        author: "acc_someone_else",
    };
    assert_eq!(
        decide(&kv, &approver, "policy.change.approve", other),
        Ok(())
    );
    let author = person(&["policy-author"]);
    assert_eq!(
        decide(&kv, &author, "policy.change.approve", other),
        Err(Denial::Missing)
    );
}

#[tokio::test]
async fn a_custom_role_with_two_permissions_allows_exactly_those_two() {
    let kv = kv();
    let granted = ["finding.read", "finding.update"];
    custom_roles::create(
        &kv,
        DEFAULT_TENANT,
        10,
        RoleDraft {
            id: "help-desk".into(),
            name: "Help desk".into(),
            summary: "Triages findings.".into(),
            permissions: granted.iter().map(ToString::to_string).collect(),
        },
    )
    .await
    .unwrap();
    let caller = person(&["help-desk"]);
    let catalogue = catalogue().unwrap();
    let allowed: Vec<&str> = catalogue
        .realm_permissions(Realm::Console)
        .filter(|p| decide(&kv, &caller, &p.id, Target::Collection).is_ok())
        .map(|p| p.id.as_str())
        .collect();
    assert_eq!(allowed, granted);

    let other_org = AuthContext {
        tenant_id: "org-other".into(),
        ..caller
    };
    assert_eq!(
        decide(&kv, &other_org, "finding.read", Target::Collection),
        Err(Denial::Missing)
    );
}

#[tokio::test]
async fn custom_roles_are_checked_and_bounded() {
    let kv = kv();
    let draft = |id: &str, permissions: &[&str]| RoleDraft {
        id: id.into(),
        name: "Role".into(),
        summary: String::new(),
        permissions: permissions.iter().map(ToString::to_string).collect(),
    };
    for (id, permissions) in [
        ("auditor", &["audit.read"][..]),
        ("Bad Id", &["audit.read"][..]),
        ("empty", &[][..]),
        ("unknown", &["policy.everything"][..]),
        ("operator-only", &["setting.write"][..]),
        ("device-only", &["device.self.ingest"][..]),
    ] {
        assert!(
            custom_roles::create(&kv, DEFAULT_TENANT, 10, draft(id, permissions))
                .await
                .is_err(),
            "role `{id}` must be refused"
        );
    }
    custom_roles::create(&kv, DEFAULT_TENANT, 1, draft("first", &["audit.read"]))
        .await
        .unwrap();
    assert!(
        custom_roles::create(&kv, DEFAULT_TENANT, 1, draft("second", &["audit.read"]))
            .await
            .is_err()
    );
    assert!(
        custom_roles::update(&kv, DEFAULT_TENANT, draft("auditor", &["audit.read"]), 1)
            .await
            .is_err()
    );
    custom_roles::delete(&kv, DEFAULT_TENANT, "first")
        .await
        .unwrap();
    assert_eq!(
        decide(&kv, &person(&["first"]), "audit.read", Target::Collection),
        Err(Denial::Missing)
    );
}

#[test]
fn an_agent_session_proposes_but_never_writes() {
    let kv = kv();
    let agent = ctx(
        AuthPlane::Console,
        PrincipalKind::AgentSession,
        &["policy-author"],
    );
    assert_eq!(
        decide(&kv, &agent, "policy.change.propose", Target::Collection),
        Ok(())
    );
    assert_eq!(
        forbidden_reason(decide(
            &kv,
            &agent,
            "policy.draft.write",
            Target::Collection
        )),
        "AGENT_SESSION_PROPOSE_ONLY"
    );
}

#[test]
fn one_person_never_uses_policy_write_and_response_together() {
    let kv = kv();
    let both = person(&["policy-author", "responder"]);
    for permission in ["policy.draft.write", "response.execute"] {
        assert_eq!(
            forbidden_reason(decide(&kv, &both, permission, Target::Collection)),
            "SEPARATION_OF_DUTIES"
        );
    }
    assert_eq!(
        decide(&kv, &both, "finding.read", Target::Collection),
        Ok(())
    );
    assert_eq!(
        decide(
            &kv,
            &person(&["responder"]),
            "response.execute",
            Target::Collection
        ),
        Ok(())
    );
}

#[test]
fn realms_do_not_cross() {
    let kv = kv();
    let operator = ctx(
        AuthPlane::Operator,
        PrincipalKind::Person,
        &["platform-operator"],
    );
    assert_eq!(
        decide(&kv, &operator, "setting.write", Target::Collection),
        Ok(())
    );
    assert_eq!(
        decide(&kv, &operator, "audit.read", Target::Collection),
        Err(Denial::Missing)
    );
    let owner = person(&["owner", "platform-operator"]);
    assert_eq!(
        decide(&kv, &owner, "setting.write", Target::Collection),
        Err(Denial::Missing)
    );
    assert_eq!(
        decide(&kv, &owner, "no.such.permission", Target::Collection),
        Err(Denial::Unknown)
    );
}

#[test]
fn a_device_credential_carries_only_its_own_operation() {
    let kv = kv();
    let mut device = ctx(AuthPlane::Device, PrincipalKind::Device, &[]);
    device.token_scopes = vec!["device.self.checkin".into()];
    assert_eq!(
        decide(&kv, &device, "device.self.checkin", Target::Collection),
        Ok(())
    );
    assert_eq!(
        decide(&kv, &device, "device.self.ingest", Target::Collection),
        Err(Denial::Missing)
    );
    assert_eq!(
        decide(&kv, &device, "audit.read", Target::Collection),
        Err(Denial::Missing)
    );
}

#[test]
fn bindable_roles_follow_the_plane() {
    assert!(is_bindable_role(AuthPlane::Console, "auditor"));
    assert!(is_bindable_role(AuthPlane::Console, "help-desk"));
    assert!(!is_bindable_role(AuthPlane::Console, "platform-operator"));
    assert!(is_bindable_role(AuthPlane::Operator, "platform-operator"));
    assert!(!is_bindable_role(AuthPlane::Operator, "auditor"));
    assert!(!is_bindable_role(AuthPlane::Operator, "help-desk"));
    assert!(!is_bindable_role(AuthPlane::Console, "*"));
}

#[test]
fn every_permission_reaches_a_cedar_decision() {
    let kv = kv();
    let catalogue = catalogue().unwrap();
    for (realm, plane) in [
        (Realm::Console, AuthPlane::Console),
        (Realm::Operator, AuthPlane::Operator),
    ] {
        let caller = ctx(
            plane,
            PrincipalKind::ServiceAccount,
            &all_builtin_roles(realm)
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        );
        for permission in catalogue.realm_permissions(realm) {
            for target in [Target::Collection, Target::Named { id: "rec_1" }] {
                assert_eq!(
                    decide(&kv, &caller, &permission.id, target),
                    Ok(()),
                    "{}",
                    permission.id
                );
            }
        }
    }
}
