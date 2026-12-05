// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde_json::json;

use crate::access::{Binding, RoleBindings};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalKind};
use crate::federation::oidc_authzen::{
    AuthZenAction, AuthZenEvaluationRequest, AuthZenResource, AuthZenSubject, Subjects,
    evaluate_authzen_decision,
};
use crate::routes::gitops::store::{NS_CHANGES, tenant_key};
use crate::routes::gitops::types::PolicyChangeRecord;
use crate::store::kv::Expect;
use crate::store::{AppState, StorageBackend};

fn approve(subject: &str, change: &str) -> AuthZenEvaluationRequest {
    AuthZenEvaluationRequest {
        subject: AuthZenSubject {
            subject_type: "user".into(),
            id: subject.into(),
        },
        action: AuthZenAction {
            name: "policy.change.approve".into(),
        },
        resource: AuthZenResource {
            resource_type: "PolicyChange".into(),
            id: change.into(),
        },
        context: json!({}),
    }
}

#[tokio::test]
async fn an_author_is_never_told_they_may_approve_their_own_change() {
    let app = AppState::init(StorageBackend::Memory, false).unwrap();
    let record: PolicyChangeRecord = serde_json::from_value(json!({
        "id": "chg_1",
        "tenantId": DEFAULT_TENANT,
        "title": "Tighten shell rules",
        "description": "",
        "state": "CHECKED",
        "proposerId": "acc_author",
        "proposerKind": "human",
        "sourceRef": "",
        "operations": [],
        "diff": null,
        "checkErrors": [],
        "replaySummary": null,
        "simulationJobId": null,
        "rolloutRing": null,
        "requiresHumanApproval": true,
        "approvedBy": null,
        "deniedBy": null,
        "deniedReason": null,
        "createdAt": "2026-01-01T00:00:00Z",
        "updatedAt": "2026-01-01T00:00:00Z"
    }))
    .unwrap();
    app.kv
        .put(
            NS_CHANGES,
            &tenant_key(DEFAULT_TENANT, "chg_1"),
            Expect::Absent,
            &record,
        )
        .unwrap();
    let bindings = RoleBindings::default();
    for principal in ["acc_author", "acc_other"] {
        bindings.rebind(
            DEFAULT_TENANT,
            principal,
            Binding {
                kind: PrincipalKind::Person,
                roles: vec!["policy-approver".into()],
            },
        );
    }
    let gateway = AuthContext {
        principal_id: "svc_gateway".into(),
        tenant_id: DEFAULT_TENANT.into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::ServiceAccount,
        roles: vec!["gateway".into()],
        token_scopes: None,
        confirmation: ConfirmAssertion::None,
    };
    let subjects = Subjects {
        tenant: None,
        bindings: &bindings,
        caller: &gateway,
        delegated: true,
    };
    assert!(!evaluate_authzen_decision(&app, &subjects, &approve("acc_author", "chg_1")).await);
    assert!(evaluate_authzen_decision(&app, &subjects, &approve("acc_other", "chg_1")).await);
    assert!(
        !evaluate_authzen_decision(&app, &subjects, &approve("acc_other", "chg_missing")).await,
        "a change that does not exist in the organisation is refused"
    );
}
