// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A rollout must act on the change as it is under the store lock, not as it was when the
//! request began: a concurrent check, deny or approval requirement must win over a stale apply.

use std::time::Duration;

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion};
use crate::store::{AppState, StorageBackend};

use super::diff::compute_effective_hash;
use super::lifecycle::RolloutIntent;
use super::store::GitopsStore;
use super::tests::git_binding_body;
use super::types::{
    CreatePolicyChangeRequest, DenyChangeRequest, PolicyChangeOp, PolicyChangeRecord,
    PolicyChangeState,
};

fn human(name: &str, step_up: bool) -> AuthContext {
    AuthContext {
        principal_id: name.into(),
        tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
        plane: AuthPlane::Console,
        kind: crate::auth::PrincipalKind::ServiceAccount,
        roles: crate::access::builtin_roles_without_response(),
        token_scopes: None,
        sponsor: None,
        confirmation: if step_up {
            ConfirmAssertion::StepUpVerified
        } else {
            ConfirmAssertion::ConfirmedIntent
        },
    }
}

async fn checked_change(
    state: &AppState,
    store: &GitopsStore,
    owner: &AuthContext,
) -> PolicyChangeRecord {
    let created = store
        .create_change(
            owner,
            CreatePolicyChangeRequest {
                title: "race".into(),
                description: String::new(),
                proposer_kind: None,
                source_ref: String::new(),
                operations: vec![PolicyChangeOp::UpdateRuleMode {
                    rule_id: "essentials.credential-stores".into(),
                    mode: grdr_model::Mode::Watch,
                }],
            },
            false,
        )
        .await
        .unwrap();
    store.check_change(state, owner, &created.id).await.unwrap()
}

fn fixture() -> (AppState, GitopsStore) {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let store = GitopsStore::new(&state);
    (state, store)
}

#[tokio::test]
async fn a_change_denied_after_it_was_read_is_not_applied() {
    let (state, store) = fixture();
    let alice = human("alice", true);
    let checked = checked_change(&state, &store, &alice).await;
    let seen = checked.version;

    store
        .deny_change(
            &human("carol", true),
            &checked.id,
            DenyChangeRequest {
                reason: "no".into(),
            },
        )
        .await
        .unwrap();
    let err = store
        .commit_rollout(
            &state,
            &alice,
            &checked.id,
            None,
            RolloutIntent::Apply { seen_version: seen },
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason(), "ETAG_MISMATCH");
    let reread = store.get_change(&alice, &checked.id).await.unwrap();
    assert_eq!(reread.state, PolicyChangeState::Denied);
}

#[tokio::test]
async fn a_change_rechecked_after_it_was_read_is_not_applied_on_the_old_reading() {
    let (state, store) = fixture();
    let alice = human("alice", true);
    let checked = checked_change(&state, &store, &alice).await;
    let seen = checked.version;

    store
        .check_change(&state, &alice, &checked.id)
        .await
        .unwrap();
    let err = store
        .commit_rollout(
            &state,
            &alice,
            &checked.id,
            None,
            RolloutIntent::Apply { seen_version: seen },
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason(), "ETAG_MISMATCH");
}

#[tokio::test]
async fn approval_requirements_are_rechecked_on_the_record_under_the_lock() {
    let (state, store) = fixture();
    let alice = human("alice", true);
    let checked = checked_change(&state, &store, &alice).await;

    // A concurrent check made the change need a human approver; the apply path must notice.
    let mut loaded = store.load_change(&alice, &checked.id).unwrap();
    loaded.value.requires_human_approval = true;
    store
        .save_change(&mut loaded.value, loaded.version)
        .unwrap();
    let seen = loaded.value.version;
    let err = store
        .commit_rollout(
            &state,
            &alice,
            &checked.id,
            None,
            RolloutIntent::Apply { seen_version: seen },
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason(), "INVALID_CHANGE_STATE");

    // The approve path still refuses the proposer, and a missing step-up on a widening change.
    let self_approve = store
        .commit_rollout(
            &state,
            &alice,
            &checked.id,
            None,
            RolloutIntent::Approve { seen_version: seen },
        )
        .await
        .unwrap_err();
    assert_eq!(self_approve.reason(), "PROPOSER_SELF_APPROVAL_FORBIDDEN");
    let mut widening = store.load_change(&alice, &checked.id).unwrap();
    if let Some(diff) = widening.value.diff.as_mut() {
        diff.is_widening = true;
    }
    store
        .save_change(&mut widening.value, widening.version)
        .unwrap();
    let seen = widening.value.version;
    let no_step_up = store
        .commit_rollout(
            &state,
            &human("dave", false),
            &checked.id,
            None,
            RolloutIntent::Approve { seen_version: seen },
        )
        .await
        .unwrap_err();
    assert_eq!(no_step_up.reason(), "STEP_UP_KEY_NOT_REGISTERED");
    let reread = store.get_change(&alice, &checked.id).await.unwrap();
    assert_ne!(reread.state, PolicyChangeState::Applied);
    assert_ne!(reread.state, PolicyChangeState::RollingOut);
}

#[tokio::test]
async fn resuming_a_halted_widening_requires_a_distinct_approver() {
    let (state, store) = fixture();
    let author = human("alice", true);
    let checked = checked_change(&state, &store, &author).await;
    let mut loaded = store.load_change(&author, &checked.id).unwrap();
    loaded.value.diff.as_mut().unwrap().is_widening = true;
    loaded.value.state = PolicyChangeState::Halted;
    store
        .save_change(&mut loaded.value, loaded.version)
        .unwrap();

    let writer = AuthContext {
        kind: crate::auth::PrincipalKind::Person,
        roles: vec!["gitops-operator".into()],
        token_scopes: None,
        sponsor: None,
        ..human("bob", true)
    };
    for (actor, reason) in [
        (&author, "PROPOSER_SELF_APPROVAL_FORBIDDEN"),
        (&writer, "PERMISSION_DENIED"),
    ] {
        let error = store
            .resume_change(&state, actor, &checked.id)
            .await
            .unwrap_err();
        assert_eq!(error.reason(), reason);
    }
    let change = store.get_change(&author, &checked.id).await.unwrap();
    assert_eq!(change.state, PolicyChangeState::Halted);
}

#[tokio::test]
async fn a_lock_taken_after_the_pre_check_stops_the_rollout() {
    let (state, store) = fixture();
    let alice = human("alice", true);
    let checked = checked_change(&state, &store, &alice).await;
    let mut loaded = store.load_change(&alice, &checked.id).unwrap();
    loaded.value.requires_human_approval = false;
    store
        .save_change(&mut loaded.value, loaded.version)
        .unwrap();
    let seen = loaded.value.version;
    let before =
        compute_effective_hash(state.inner.read().await.packs_for(&alice.tenant_id)).unwrap();

    let operator = AuthContext {
        principal_id: "op-alice".into(),
        tenant_id: "operator-realm".into(),
        plane: AuthPlane::Operator,
        kind: crate::auth::PrincipalKind::Person,
        roles: vec!["gitops-operator".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ConfirmedIntent,
    };
    let binding = serde_json::from_value(git_binding_body()).unwrap();
    store
        .upsert_binding(&state, &operator, binding, None)
        .await
        .unwrap();

    let err = store
        .commit_rollout(
            &state,
            &alice,
            &checked.id,
            None,
            RolloutIntent::Apply { seen_version: seen },
        )
        .await
        .unwrap_err();
    assert_eq!(err.reason(), "GITOPS_LOCKED");
    assert_eq!(
        compute_effective_hash(state.inner.read().await.packs_for(&alice.tenant_id)).unwrap(),
        before,
        "no pack may be written under an active lock"
    );
}

fn operator() -> AuthContext {
    AuthContext {
        principal_id: "op-alice".into(),
        tenant_id: "operator-realm".into(),
        plane: AuthPlane::Operator,
        kind: crate::auth::PrincipalKind::Person,
        roles: vec!["gitops-operator".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::ConfirmedIntent,
    }
}

async fn approved_change(
    state: &AppState,
    store: &GitopsStore,
    owner: &AuthContext,
) -> (String, u64) {
    let checked = checked_change(state, store, owner).await;
    let mut loaded = store.load_change(owner, &checked.id).unwrap();
    loaded.value.requires_human_approval = false;
    store
        .save_change(&mut loaded.value, loaded.version)
        .unwrap();
    (checked.id, loaded.value.version)
}

#[tokio::test]
async fn a_binding_waits_for_an_in_flight_console_rollout() {
    let (state, console) = fixture();
    let operator_store = GitopsStore::new(&state);
    let held = console.lock_policy_writes().await;
    let binding = serde_json::from_value(git_binding_body()).unwrap();
    let op = operator();
    let bind = operator_store.upsert_binding(&state, &op, binding, None);
    tokio::pin!(bind);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut bind)
            .await
            .is_err(),
        "the operator binding must wait on the policy write gate the rollout holds"
    );
    drop(held);
    bind.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_rollout_and_binding_never_leave_the_lock_pinned_to_stale_packs() {
    for _ in 0..16 {
        let (state, console) = fixture();
        let operator_store = GitopsStore::new(&state);
        let alice = human("alice", true);
        let (change_id, seen) = approved_change(&state, &console, &alice).await;
        let before =
            compute_effective_hash(state.inner.read().await.packs_for(&alice.tenant_id)).unwrap();
        let binding = serde_json::from_value(git_binding_body()).unwrap();
        let op = operator();
        let (rolled, bound) = tokio::join!(
            console.commit_rollout(
                &state,
                &alice,
                &change_id,
                None,
                RolloutIntent::Apply { seen_version: seen },
            ),
            operator_store.upsert_binding(&state, &op, binding, None),
        );
        let bound = bound.unwrap();
        let guard = state.inner.read().await;
        let after = compute_effective_hash(guard.packs_for(&alice.tenant_id)).unwrap();
        let global_after = compute_effective_hash(&guard.packs).unwrap();
        match rolled {
            Ok(_) => assert_ne!(after, before, "an applied rollout changes the packs"),
            Err(err) => {
                assert_eq!(err.reason(), "GITOPS_LOCKED");
                assert_eq!(after, before, "no pack may be written under an active lock");
            }
        }
        assert_eq!(
            bound.expected_effective_hash, global_after,
            "the lock pins the server-wide baseline packs"
        );
    }
}
