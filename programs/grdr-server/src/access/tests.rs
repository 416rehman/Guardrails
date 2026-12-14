// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_schema::access::{Realm, catalogue};

use super::custom_roles::{self, RoleDraft};
use super::*;
use crate::auth::{ConfirmAssertion, PrincipalKind};
use crate::store::organisation_tests::FIXTURE_ID as DEFAULT_TENANT;
use crate::store::{AppState, StorageBackend};

fn ctx(plane: AuthPlane, kind: PrincipalKind, roles: &[&str]) -> AuthContext {
    AuthContext {
        principal_id: "acc_person".into(),
        tenant_id: DEFAULT_TENANT.into(),
        plane,
        kind,
        roles: roles.iter().map(ToString::to_string).collect(),
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    }
}

fn person(roles: &[&str]) -> AuthContext {
    ctx(AuthPlane::Console, PrincipalKind::Person, roles)
}

fn kv() -> DurableKv {
    app().kv
}

fn app() -> AppState {
    AppState::init(StorageBackend::Memory, false).unwrap()
}

/// An owner who proved presence with a passkey, as a custom role change needs.
fn owner() -> AuthContext {
    AuthContext {
        principal_id: "acc_owner".into(),
        confirmation: ConfirmAssertion::StepUpVerified,
        ..person(&["owner"])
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
        author_sponsor: None,
    };
    assert_eq!(
        forbidden_reason(decide(&kv, &approver, "policy.change.approve", own)),
        "PROPOSER_SELF_APPROVAL_FORBIDDEN"
    );
    let other = Target::PolicyChange {
        id: "chg_1",
        author: "acc_someone_else",
        author_sponsor: None,
    };
    assert_eq!(
        decide(&kv, &approver, "policy.change.approve", other),
        Ok(())
    );
    let own_agent = Target::PolicyChange {
        id: "chg_1",
        author: "agent:assistant",
        author_sponsor: Some("acc_person"),
    };
    assert_eq!(
        forbidden_reason(decide(&kv, &approver, "policy.change.approve", own_agent)),
        "PROPOSER_SELF_APPROVAL_FORBIDDEN"
    );
    let author = person(&["policy-author"]);
    assert_eq!(
        decide(&kv, &author, "policy.change.approve", other),
        Err(Denial::Missing)
    );
}

#[tokio::test]
async fn a_custom_role_with_two_permissions_allows_exactly_those_two() {
    let app = app();
    let granted = ["finding.read", "finding.update"];
    custom_roles::create(&app, &owner(), 10, draft("help-desk", &granted))
        .await
        .unwrap();
    let caller = person(&["help-desk"]);
    let catalogue = catalogue().unwrap();
    let allowed: Vec<&str> = catalogue
        .realm_permissions(Realm::Console)
        .filter(|p| decide(&app, &caller, &p.id, Target::Collection).is_ok())
        .map(|p| p.id.as_str())
        .collect();
    assert_eq!(allowed, granted);

    let other_org = AuthContext {
        tenant_id: "org-other".into(),
        ..caller
    };
    assert_eq!(
        decide(&app, &other_org, "finding.read", Target::Collection),
        Err(Denial::Missing)
    );
}

#[tokio::test]
async fn custom_roles_are_checked_and_bounded() {
    let app = app();
    let owner = owner();
    for (id, permissions) in [
        ("auditor", &["audit.read"][..]),
        ("Bad Id", &["audit.read"][..]),
        ("empty", &[][..]),
        ("unknown", &["policy.everything"][..]),
        ("operator-only", &["setting.write"][..]),
        ("device-only", &["device.self.ingest"][..]),
    ] {
        assert!(
            custom_roles::create(&app, &owner, 10, draft(id, permissions))
                .await
                .is_err(),
            "role `{id}` must be refused"
        );
    }
    custom_roles::create(&app, &owner, 1, draft("first", &["audit.read"]))
        .await
        .unwrap();
    assert!(
        custom_roles::create(&app, &owner, 1, draft("second", &["audit.read"]))
            .await
            .is_err()
    );
    assert!(
        custom_roles::update(&app, &owner, draft("auditor", &["audit.read"]), 1)
            .await
            .is_err()
    );
    assert_eq!(
        decide(&app, &person(&["first"]), "audit.read", Target::Collection),
        Ok(())
    );
    custom_roles::delete(&app, &owner, "first").await.unwrap();
    assert_eq!(
        decide(&app, &person(&["first"]), "audit.read", Target::Collection),
        Err(Denial::Missing),
        "a deleted role grants nothing at once on this replica"
    );
}

#[tokio::test]
async fn a_resource_that_is_also_the_caller_or_its_role_is_decided_not_refused() {
    let app = app();
    let owner = owner();
    assert_eq!(
        decide(&app, &owner, "role.read", Target::Named { id: "owner" }),
        Ok(()),
        "a role the caller holds"
    );
    assert_eq!(
        decide(
            &app,
            &owner,
            "account.read",
            Target::Named { id: "acc_owner" }
        ),
        Ok(()),
        "the caller's own account"
    );
    custom_roles::create(&app, &owner, 10, draft(DEFAULT_TENANT, &["role.read"]))
        .await
        .unwrap();
    let holder = person(&[DEFAULT_TENANT]);
    assert_eq!(
        decide(&app, &holder, "role.read", Target::Collection),
        Ok(()),
        "a custom role named after its organisation"
    );
    assert_eq!(
        decide(&app, &holder, "account.read", Target::Collection),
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
    device.token_scopes = Some(vec!["device.self.checkin".into()]);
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
        let caller = AuthContext {
            principal_id: match realm {
                Realm::Console => crate::auth::CONSOLE_ADMIN_ID.into(),
                _ => caller.principal_id,
            },
            ..caller
        };
        for permission in catalogue.realm_permissions(realm) {
            if cedar::requires_record(realm, &permission.id) {
                for target in [Target::Collection, Target::Named { id: "rec_1" }] {
                    assert_eq!(
                        forbidden_reason(decide(&kv, &caller, &permission.id, target)),
                        "RECORD_OWNER_REQUIRED",
                        "{} must refuse collection/named target",
                        permission.id
                    );
                }
                let record_target = if permission.resource == "PolicyChange" {
                    Target::PolicyChange {
                        id: "rec_1",
                        author: "acc_author",
                        author_sponsor: None,
                    }
                } else {
                    Target::Requested {
                        id: "rec_1",
                        requester: "ses_1",
                        requester_sponsor: Some("acc_requester"),
                    }
                };
                assert_eq!(
                    decide(&kv, &caller, &permission.id, record_target),
                    Ok(()),
                    "{}",
                    permission.id
                );
            } else {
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
}

#[tokio::test]
async fn wide_response_counts_as_response_for_separation_of_duties() {
    let app = app();
    custom_roles::create(
        &app,
        &owner(),
        10,
        draft(
            "policy-and-wide",
            &["policy.draft.write", "response.execute.wide"],
        ),
    )
    .await
    .unwrap();
    let mixed = person(&["policy-and-wide"]);
    for permission in ["policy.draft.write", "response.execute.wide"] {
        assert_eq!(
            forbidden_reason(decide(&app, &mixed, permission, Target::Collection)),
            "SEPARATION_OF_DUTIES"
        );
    }
}

#[test]
fn service_accounts_are_held_to_separation_of_duties_but_the_deployment_token_is_not() {
    let kv = kv();
    let service = ctx(
        AuthPlane::Console,
        PrincipalKind::ServiceAccount,
        &["policy-author", "responder"],
    );
    assert_eq!(
        forbidden_reason(decide(
            &kv,
            &service,
            "response.execute",
            Target::Collection
        )),
        "SEPARATION_OF_DUTIES"
    );
    let deployment = AuthContext {
        principal_id: crate::auth::CONSOLE_ADMIN_ID.into(),
        ..service.clone()
    };
    assert_eq!(
        decide(&kv, &deployment, "response.execute", Target::Collection),
        Ok(())
    );
    let person_named_like_it = AuthContext {
        kind: PrincipalKind::Person,
        ..deployment
    };
    assert_eq!(
        forbidden_reason(decide(
            &kv,
            &person_named_like_it,
            "response.execute",
            Target::Collection
        )),
        "SEPARATION_OF_DUTIES"
    );
}

#[test]
fn an_organisation_wide_kill_needs_wide_response() {
    let kv = kv();
    let technician = person(&["provider-response-technician"]);
    let refused =
        require_kill_scope(&kv, &technician, grdr_model::KillScope::Organisation).unwrap_err();
    assert_eq!(refused.reason(), "PERMISSION_DENIED");
    assert!(require_kill_scope(&kv, &technician, grdr_model::KillScope::Device).is_ok());
    assert!(require_kill_scope(&kv, &technician, grdr_model::KillScope::Session).is_ok());
    let responder = person(&["responder"]);
    assert!(require_kill_scope(&kv, &responder, grdr_model::KillScope::Organisation).is_ok());
}

#[test]
fn a_requester_never_approves_their_own_request() {
    let kv = kv();
    for (role, permission) in [
        ("privacy-officer", "reidentify.approve"),
        ("policy-approver", "exception.approve"),
    ] {
        let approver = person(&[role]);
        let own = Target::Requested {
            id: "req_1",
            requester: "acc_person",
            requester_sponsor: None,
        };
        assert_eq!(
            forbidden_reason(decide(&kv, &approver, permission, own)),
            "REQUESTER_SELF_APPROVAL_FORBIDDEN"
        );
        let other = Target::Requested {
            id: "req_1",
            requester: "acc_other",
            requester_sponsor: Some("acc_third"),
        };
        assert_eq!(decide(&kv, &approver, permission, other), Ok(()));
        let own_agent = Target::Requested {
            id: "req_1",
            requester: "ses_agent",
            requester_sponsor: Some("acc_person"),
        };
        assert_eq!(
            forbidden_reason(decide(&kv, &approver, permission, own_agent)),
            "REQUESTER_SELF_APPROVAL_FORBIDDEN"
        );
    }
}

#[test]
fn an_agent_session_never_asks_to_reidentify() {
    let kv = kv();
    let agent = ctx(
        AuthPlane::Console,
        PrincipalKind::AgentSession,
        &["investigator"],
    );
    assert_eq!(
        forbidden_reason(decide(
            &kv,
            &agent,
            "reidentify.request",
            Target::Collection
        )),
        "AGENT_SESSION_METADATA_ONLY"
    );
    assert_eq!(
        decide(
            &kv,
            &person(&["investigator"]),
            "reidentify.request",
            Target::Collection
        ),
        Ok(())
    );
}

#[test]
fn an_agent_token_reaches_only_what_both_its_scopes_and_its_sponsor_grant() {
    let kv = kv();
    let mut agent = ctx(
        AuthPlane::Console,
        PrincipalKind::AgentSession,
        &["auditor"],
    );
    agent.token_scopes = Some(vec![
        "audit.read".into(),
        "overview.read".into(),
        "verdict.evaluate".into(),
    ]);
    assert_eq!(
        decide(&kv, &agent, "audit.read", Target::Collection),
        Ok(())
    );
    assert_eq!(
        decide(&kv, &agent, "privacy.settings.read", Target::Collection),
        Err(Denial::Missing),
        "the sponsor holds it but the token does not"
    );
    assert_eq!(
        decide(&kv, &agent, "verdict.evaluate", Target::Collection),
        Err(Denial::Missing),
        "the token names it but the sponsor does not hold it"
    );
    let unsponsored = AuthContext {
        roles: Vec::new(),
        ..agent
    };
    assert_eq!(
        decide(&kv, &unsponsored, "audit.read", Target::Collection),
        Err(Denial::Missing)
    );
}

#[test]
fn every_named_permission_is_in_the_catalogue_and_code_names_none_other() {
    let catalogue = catalogue().unwrap();
    for id in perm::ALL {
        assert!(
            catalogue.permission(id).is_some(),
            "`{id}` is not catalogued"
        );
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stray = Vec::new();
    scan_for_permission_literals(&src, catalogue, &mut stray);
    assert!(
        stray.is_empty(),
        "name these through `access::perm`: {stray:?}"
    );
}

/// Every catalogue id written as a string literal in non-test server code outside `perm.rs`.
fn scan_for_permission_literals(
    dir: &std::path::Path,
    catalogue: &grdr_schema::access::Catalogue,
    stray: &mut Vec<String>,
) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "tests" {
                scan_for_permission_literals(&path, catalogue, stray);
            }
            continue;
        }
        if !name.ends_with(".rs") || name.ends_with("tests.rs") || name == "perm.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace("\r\n", "\n");
        let code = text
            .split("#[cfg(test)]\nmod tests {")
            .next()
            .unwrap_or_default();
        for permission in catalogue.permissions() {
            if code.contains(&format!("\"{}\"", permission.id)) {
                stray.push(format!("{} in {}", permission.id, path.display()));
            }
        }
    }
}

#[test]
fn route_capability_precheck_is_confined_to_edge_middleware() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut callers = Vec::new();
    collect_symbol_callers(&src, "require_route_capability", &mut callers);
    callers.sort();
    assert_eq!(
        callers,
        vec!["access/mod.rs", "rest/mod.rs", "rpc/authorize.rs"]
    );
}

fn collect_symbol_callers(dir: &std::path::Path, symbol: &str, out: &mut Vec<String>) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "tests" {
                collect_symbol_callers(&path, symbol, out);
            }
            continue;
        }
        if !name.ends_with(".rs") || name.ends_with("tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace("\r\n", "\n");
        let code = text.split("#[cfg(test)]\nmod tests {").next().unwrap_or("");
        if code.contains(symbol) {
            let rel = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

#[tokio::test]
async fn the_person_an_agent_session_runs_for_never_approves_its_exception() {
    let app = AppState::init(StorageBackend::Memory, true).unwrap();
    let (approval_id, session_id) = {
        let guard = app.inner.read().await;
        let approval = &guard.approvals[0];
        let has_reported_user = guard
            .attempts
            .iter()
            .filter(|a| a.session_id == approval.session_id)
            .any(|a| a.user_id.is_some())
            || guard
                .devices
                .iter()
                .find(|d| d.id == approval.device_id)
                .is_some_and(|d| d.user_id.is_some());
        assert!(
            has_reported_user,
            "seeded approval carries endpoint-reported user_id"
        );
        (approval.id.clone(), approval.session_id.clone())
    };

    // Endpoint-reported `attempts.user_id` and `device.user_id` never bind the Console sponsor.
    assert_eq!(
        app.approval_requester(DEFAULT_TENANT, &approval_id)
            .await
            .and_then(|r| r.person),
        None
    );

    // An authoritative OAuth/federation session lease binds the sponsor in the `acc_...` space.
    let fed = crate::federation::FederationState::from_app(app.clone());
    let _tok = fed
        .mint_test_token(
            DEFAULT_TENANT,
            "agent:spiffe",
            "mcp:invoke",
            "https://grdr.example.internal",
            300,
        )
        .await;
    assert_eq!(
        app.session_sponsor(DEFAULT_TENANT, "ses_test"),
        Some(crate::federation::TEST_SPONSOR.into())
    );
    app.bind_session_sponsor(DEFAULT_TENANT, &session_id, "acc_maya");
    assert_eq!(
        app.approval_requester(DEFAULT_TENANT, &approval_id)
            .await
            .and_then(|r| r.person),
        Some("acc_maya".into())
    );

    let mut approver = ctx(
        AuthPlane::Console,
        PrincipalKind::Person,
        &["policy-approver"],
    );
    approver.principal_id = "acc_maya".into();
    let refused = app
        .require_approval_decider(&approver, &approval_id)
        .await
        .unwrap_err();
    assert_eq!(refused.reason(), "REQUESTER_SELF_APPROVAL_FORBIDDEN");
    approver.principal_id = "acc_someone_else".into();
    assert!(
        app.require_approval_decider(&approver, &approval_id)
            .await
            .is_ok()
    );
}

#[test]
fn all_approval_permissions_require_record_targets() {
    let kv = kv();
    let admin = AuthContext {
        principal_id: crate::auth::CONSOLE_ADMIN_ID.into(),
        ..ctx(
            AuthPlane::Console,
            PrincipalKind::ServiceAccount,
            &all_builtin_roles(Realm::Console)
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        )
    };
    for permission in [
        perm::POLICY_CHANGE_APPROVE,
        perm::EXCEPTION_APPROVE,
        perm::REIDENTIFY_APPROVE,
    ] {
        assert!(
            cedar::requires_record(Realm::Console, permission),
            "`{permission}` must require a record target"
        );
        assert_eq!(
            forbidden_reason(decide(&kv, &admin, permission, Target::Collection)),
            "RECORD_OWNER_REQUIRED"
        );
        assert_eq!(
            forbidden_reason(decide(
                &kv,
                &admin,
                permission,
                Target::Named { id: "rec_1" }
            )),
            "RECORD_OWNER_REQUIRED"
        );
    }
}

#[test]
fn agent_session_with_policy_author_cannot_mutate_others_policy_change() {
    let kv = kv();
    let agent = ctx(
        AuthPlane::Console,
        PrincipalKind::AgentSession,
        &["policy-author"],
    );
    let own = Target::PolicyChange {
        id: "chg_own",
        author: "acc_person",
        author_sponsor: None,
    };
    assert_eq!(
        decide(&kv, &agent, perm::POLICY_CHANGE_PROPOSE, own),
        Ok(())
    );
    let other = Target::PolicyChange {
        id: "chg_other",
        author: "acc_alice",
        author_sponsor: None,
    };
    assert_eq!(
        forbidden_reason(decide(&kv, &agent, perm::POLICY_CHANGE_PROPOSE, other)),
        "POLICY_CHANGE_NOT_OWNED"
    );
}

#[tokio::test]
async fn session_sponsor_kv_keys_are_prefix_isolated_and_tenant_scoped() {
    let mut app = AppState::init(StorageBackend::Memory, true).unwrap();
    let mut limits = (*app.limits).clone();
    limits.server.federation.max_leases = 3;
    app.limits = std::sync::Arc::new(limits);

    let (approval_id, session_id) = {
        let guard = app.inner.read().await;
        let approval = &guard.approvals[0];
        (approval.id.clone(), approval.session_id.clone())
    };

    // Prefix-overlapping tenants must not collide or get evicted together.
    app.bind_session_sponsor("org:sub", "ses_colon", "acc_colon");
    app.bind_session_sponsor("org/sub", "ses_slash", "acc_slash");
    for idx in 0..=3 {
        app.bind_session_sponsor("org", &format!("ses_org_{idx}"), &format!("acc_org_{idx}"));
    }
    assert_eq!(
        app.session_sponsor("org:sub", "ses_colon"),
        Some("acc_colon".into())
    );
    assert_eq!(
        app.session_sponsor("org/sub", "ses_slash"),
        Some("acc_slash".into())
    );
    assert_eq!(app.session_sponsor("org", "ses_org_0"), None);
    assert_eq!(
        app.session_sponsor("org", "ses_org_3"),
        Some("acc_org_3".into())
    );

    // `approval_requester` and `require_approval_decider` scope sponsor lookups to the tenant.
    app.bind_session_sponsor(DEFAULT_TENANT, &session_id, "acc_default_sponsor");
    app.bind_session_sponsor("org-other", &session_id, "acc_other_sponsor");
    assert_eq!(
        app.approval_requester(DEFAULT_TENANT, &approval_id)
            .await
            .and_then(|r| r.person),
        Some("acc_default_sponsor".into())
    );
    assert_eq!(
        app.approval_requester("org-other", &approval_id)
            .await
            .and_then(|r| r.person),
        Some("acc_other_sponsor".into())
    );

    let mut approver = ctx(
        AuthPlane::Console,
        PrincipalKind::Person,
        &["policy-approver"],
    );
    approver.tenant_id = "org-other".into();
    approver.principal_id = "acc_other_sponsor".into();
    let refused = app
        .require_approval_decider(&approver, &approval_id)
        .await
        .unwrap_err();
    assert_eq!(refused.reason(), "REQUESTER_SELF_APPROVAL_FORBIDDEN");
    approver.principal_id = "acc_default_sponsor".into();
    assert!(
        app.require_approval_decider(&approver, &approval_id)
            .await
            .is_ok()
    );
}
