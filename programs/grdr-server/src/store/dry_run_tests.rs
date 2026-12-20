// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{
    ActionClass, DecideApprovalInput, DecideInput, GrantScope, Mode, PolicyPack, RuleMatch, Verdict,
};
use serde_json::Value;

use super::{AppState, StorageBackend};
use crate::auth::DEFAULT_TENANT;
use crate::routes::gitops::diff::compute_policy_diff;
use crate::routes::gitops::types::PolicyChangeOp;

const SESSION: &str = "sess-dry-1";
const DEVICE: &str = "dev-dry-1";
const SECRET_PATH: &str = "/home/ci/.ssh/id_rsa";

fn read_secret(session: Option<&str>, device: Option<&str>) -> DecideInput {
    DecideInput {
        session_id: session.map(str::to_owned),
        device_id: device.map(str::to_owned),
        device_name: None,
        agent_name: "claude-code".into(),
        action_class: ActionClass::FileRead,
        control_point: None,
        target: SECRET_PATH.into(),
        summary: None,
    }
}

fn real_secret_read() -> DecideInput {
    DecideInput {
        device_name: Some("ci-runner".into()),
        ..read_secret(Some(SESSION), Some(DEVICE))
    }
}

async fn everything_stored(state: &AppState) -> Value {
    serde_json::to_value(&*state.inner.read().await).expect("store data serialises")
}

async fn state_with_open_approval() -> AppState {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let receipt = state
        .evaluate_and_record(real_secret_read())
        .await
        .expect("real evaluation");
    assert_eq!(receipt.verdict, Verdict::StepUp);
    state
}

#[tokio::test]
async fn a_hundred_dry_runs_change_nothing_and_emit_no_live_event() {
    let state = state_with_open_approval().await;
    let before = everything_stored(&state).await;
    let mut live = state.live_tx.subscribe();

    for _ in 0..100 {
        let receipt = state
            .evaluate_dry_run(
                DEFAULT_TENANT,
                read_secret(Some(SESSION), Some(DEVICE)),
                None,
            )
            .await
            .expect("dry run");
        assert_eq!(receipt.verdict, Verdict::StepUp);
        assert_eq!(
            receipt.rule_id.as_deref(),
            Some("essentials.credential-stores")
        );
    }

    assert_eq!(everything_stored(&state).await, before);
    assert!(
        live.try_recv().is_err(),
        "a dry run must not emit a live event"
    );
}

#[tokio::test]
async fn a_dry_run_needs_no_device_and_invents_none() {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let before = everything_stored(&state).await;

    let receipt = state
        .evaluate_dry_run(DEFAULT_TENANT, read_secret(None, None), None)
        .await
        .expect("dry run without a device");

    assert_eq!(receipt.verdict, Verdict::StepUp);
    assert!(receipt.device_id.is_empty());
    assert_eq!(everything_stored(&state).await, before);
}

#[tokio::test]
async fn a_dry_run_reports_a_single_use_grant_and_leaves_it_unspent() {
    let state = state_with_open_approval().await;
    let approval_id = state.inner.read().await.approvals[0].id.clone();
    state
        .decide_approval(
            DEFAULT_TENANT,
            &approval_id,
            DecideApprovalInput {
                approve: true,
                scope: Some(GrantScope::Once),
                note: None,
                actor: Some("tester".into()),
            },
        )
        .await
        .expect("approve once");
    let before = everything_stored(&state).await;

    let receipt = state
        .evaluate_dry_run(
            DEFAULT_TENANT,
            read_secret(Some(SESSION), Some(DEVICE)),
            None,
        )
        .await
        .expect("dry run");

    assert_eq!(receipt.verdict, Verdict::Allow);
    assert!(receipt.grant_id.is_some(), "the grant would apply");
    assert_eq!(
        everything_stored(&state).await,
        before,
        "the grant is unspent"
    );

    let real = state
        .evaluate_and_record(real_secret_read())
        .await
        .expect("real evaluation after the dry run");
    assert_eq!(
        real.verdict,
        Verdict::Allow,
        "the grant was still there to spend"
    );
}

#[tokio::test]
async fn a_dry_run_against_a_draft_uses_it_while_live_policy_stays() {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let live: Vec<PolicyPack> = state.inner.read().await.packs_for(DEFAULT_TENANT).to_vec();
    let pack_id = live.first().expect("a live pack").id.clone();
    let (_, draft, check_errors) = compute_policy_diff(
        &live,
        &[PolicyChangeOp::UpsertRule {
            pack_id,
            id: Some("custom.block_draft_marker".into()),
            title: "Block draft marker".into(),
            description: "Draft rule under test".into(),
            mode: Mode::Block,
            min_grade: None,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::Exec],
                target_prefixes: vec![],
                target_contains: vec!["draft-marker".into()],
                agents: vec![],
            },
            reason_template: "Blocked by the draft".into(),
            cedar: None,
            enabled: None,
        }],
    )
    .expect("draft applies to live packs");
    assert!(check_errors.is_empty());
    let mut marker = read_secret(None, None);
    marker.action_class = ActionClass::Exec;
    marker.target = "echo draft-marker".into();

    let tested_draft = state
        .evaluate_dry_run(DEFAULT_TENANT, marker.clone(), Some(draft))
        .await
        .expect("draft dry run");
    let tested_live = state
        .evaluate_dry_run(DEFAULT_TENANT, marker, None)
        .await
        .expect("live dry run");

    assert_eq!(tested_draft.verdict, Verdict::Deny);
    assert_eq!(
        tested_draft.rule_id.as_deref(),
        Some("custom.block_draft_marker")
    );
    assert_eq!(tested_live.verdict, Verdict::Allow);
    assert_eq!(
        state.inner.read().await.packs_for(DEFAULT_TENANT),
        live.as_slice()
    );
}

#[tokio::test]
async fn a_dry_run_cannot_read_another_organisations_session_state() {
    let state = state_with_open_approval().await;
    state
        .inner
        .write()
        .await
        .respond
        .session_orgs
        .insert(SESSION.into(), "org-other".into());

    let receipt = state
        .evaluate_dry_run(
            DEFAULT_TENANT,
            read_secret(Some(SESSION), Some(DEVICE)),
            None,
        )
        .await
        .expect("dry run");

    assert_eq!(
        receipt.verdict,
        Verdict::StepUp,
        "no grant or state leaks across organisations"
    );
}

#[tokio::test]
async fn an_empty_target_is_refused_before_anything_is_evaluated() {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let mut input = read_secret(None, None);
    input.target = "  ".into();

    assert!(
        state
            .evaluate_dry_run(DEFAULT_TENANT, input, None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_real_evaluation_without_its_device_is_refused() {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let before = everything_stored(&state).await;

    assert!(
        state
            .evaluate_and_record(read_secret(None, None))
            .await
            .is_err()
    );
    assert_eq!(everything_stored(&state).await, before);
}
