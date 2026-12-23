// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::future::pending;
use std::time::Duration;

use grdr_ports::operator_namespaces::OPERATOR_HEALTH;
use grdr_proto::common::ConfigRevisionLifecycle;
use grdr_proto::operator::StageConfigRevisionRequest;

use super::*;
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::store::StorageBackend;
use crate::store::operator_ceiling::OperatorCeiling;
use crate::store::surfaces_types::{OperatorGovernanceState, TargetHealthLifecycle};

fn operator() -> AuthContext {
    AuthContext {
        principal_id: "op-admin".into(),
        tenant_id: "operator-realm".into(),
        plane: AuthPlane::Operator,
        kind: PrincipalKind::Person,
        roles: vec![crate::access::PLATFORM_OPERATOR_ROLE.into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    }
}

fn state() -> AppState {
    AppState::init(StorageBackend::Memory, false).unwrap()
}

async fn stage(state: &AppState, privacy_profile: &str) -> String {
    let (staged, _) = state
        .stage_config_revision(
            StageConfigRevisionRequest {
                capture_level: "metadata-only".into(),
                privacy_profile: privacy_profile.into(),
                retention_preset: "default".into(),
                otlp_enabled: false,
                release_channel: "stable".into(),
                summary: format!("{privacy_profile} profile"),
                ..Default::default()
            },
            &operator(),
            None,
        )
        .await
        .unwrap();
    staged.revision_id
}

fn governance(state: &AppState) -> OperatorGovernanceState {
    state
        .operator_realm
        .snapshot_governance(&state.operator_kv)
        .unwrap()
        .1
}

fn state_of(governance: &OperatorGovernanceState, id: &str) -> ConfigRevLifecycle {
    governance
        .revisions
        .iter()
        .find(|r| r.revision_id == id)
        .map(|r| r.state)
        .unwrap()
}

fn audit_kinds(state: &AppState) -> Vec<String> {
    state
        .operator_audit_entries()
        .unwrap()
        .iter()
        .map(|entry| entry.kind.clone())
        .collect()
}

#[tokio::test]
async fn a_healthy_apply_goes_through_applying_to_applied() {
    let state = state();
    let id = stage(&state, "works-council").await;

    let (config, revision, _) = state
        .apply_config_revision(&id, &operator(), None)
        .await
        .unwrap();

    assert_eq!(config.privacy_profile, "works-council");
    assert_eq!(revision.state, ConfigRevisionLifecycle::Applied);
    let after = governance(&state);
    assert_eq!(state_of(&after, &id), ConfigRevLifecycle::Applied);
    assert_eq!(
        state_of(&after, "cfg-rev-1"),
        ConfigRevLifecycle::Superseded
    );
    let kinds = audit_kinds(&state);
    assert!(kinds.contains(&KIND_APPLYING.to_owned()));
    assert!(kinds.contains(&KIND_APPLIED.to_owned()));
    assert!(!kinds.contains(&KIND_AUTO_ROLLED_BACK.to_owned()));
    for target in after
        .targets
        .iter()
        .filter(|t| t.id != "target-otlp-fanout")
    {
        assert_eq!(
            target.status,
            TargetHealthLifecycle::Healthy,
            "{}",
            target.id
        );
    }
}

#[tokio::test]
async fn a_failing_target_rolls_the_revision_back_and_the_audit_log_names_it() {
    let state = state();
    let id = stage(&state, "works-council").await;
    state.operator_kv.fail_writes_in(Some(OPERATOR_HEALTH));

    let refused = state
        .apply_config_revision(&id, &operator(), None)
        .await
        .unwrap_err();

    let shown = format!("{refused:?}");
    assert_eq!(refused.reason(), "CONFIG_ROLLED_BACK");
    assert!(shown.contains(CODE_CONFIG_ROLLED_BACK), "{shown}");
    assert!(shown.contains("Relational store"), "{shown}");
    assert!(shown.contains(&id), "{shown}");
    let after = governance(&state);
    assert_eq!(state_of(&after, &id), ConfigRevLifecycle::RolledBack);
    assert_eq!(state_of(&after, "cfg-rev-1"), ConfigRevLifecycle::Applied);
    assert_eq!(after.current.privacy_profile, "standard");
    let held = state.inner.read().await.held_ceiling.effective();
    assert_eq!(held, OperatorCeiling::from_snapshot(&after.current));
    let relational = after
        .targets
        .iter()
        .find(|t| t.id == "target-relational")
        .unwrap();
    assert_eq!(relational.status, TargetHealthLifecycle::Degraded);

    let history = state.operator_audit_entries().unwrap();
    let entry = history
        .iter()
        .find(|entry| entry.kind == KIND_AUTO_ROLLED_BACK)
        .expect("the rollback is audited");
    assert_eq!(entry.actor, SERVER_ACTOR);
    assert_eq!(entry.target, id);
    assert!(
        entry.summary.contains("Relational store"),
        "{}",
        entry.summary
    );
    assert!(
        entry.summary.contains("failed its health check"),
        "{}",
        entry.summary
    );
}

#[tokio::test]
async fn a_rolled_back_revision_is_final_and_the_next_one_applies_once_the_target_recovers() {
    let state = state();
    let failed = stage(&state, "works-council").await;
    state.operator_kv.fail_writes_in(Some(OPERATOR_HEALTH));
    state
        .apply_config_revision(&failed, &operator(), None)
        .await
        .unwrap_err();
    state.operator_kv.fail_writes_in(None);

    let again = state
        .apply_config_revision(&failed, &operator(), None)
        .await
        .unwrap_err();
    assert_eq!(again.reason(), "INVALID_ARGUMENT");

    let next = stage(&state, "works-council").await;
    state
        .apply_config_revision(&next, &operator(), None)
        .await
        .unwrap();
    let after = governance(&state);
    assert_eq!(state_of(&after, &next), ConfigRevLifecycle::Applied);
    assert_eq!(after.current.privacy_profile, "works-council");
}

#[tokio::test]
async fn an_unhealthy_exporter_does_not_roll_a_revision_back() {
    let state = state();
    assert!(
        state
            .probe_target(TargetProbe::TelemetryExporter)
            .await
            .is_err(),
        "the exporter is off by default, so its probe reports a problem"
    );
    let id = stage(&state, "standard").await;
    state
        .apply_config_revision(&id, &operator(), None)
        .await
        .expect("the exporter only reports");
    assert_eq!(
        state_of(&governance(&state), &id),
        ConfigRevLifecycle::Applied
    );
}

#[tokio::test]
async fn a_revision_that_is_no_longer_applying_cannot_be_settled() {
    let state = state();
    let id = stage(&state, "works-council").await;
    let applying = state.begin_apply(&id, &operator(), None).await.unwrap();
    state.recover_interrupted_apply().await;

    let err = state
        .settle_apply(&applying, &[], None, &operator())
        .await
        .unwrap_err();

    assert!(format!("{err:?}").contains(grdr_model::error::CODE_CONFLICT));
    assert_eq!(
        state_of(&governance(&state), &id),
        ConfigRevLifecycle::RolledBack
    );
}

#[tokio::test]
async fn a_manual_rollback_is_refused_while_a_revision_is_applying() {
    let state = state();
    let id = stage(&state, "works-council").await;
    state.begin_apply(&id, &operator(), None).await.unwrap();

    let refused = state
        .rollback_config_revision(None, "operator override", &operator(), None)
        .await
        .unwrap_err();

    assert!(format!("{refused:?}").contains(&id), "{refused:?}");
    assert_eq!(
        state_of(&governance(&state), &id),
        ConfigRevLifecycle::Applying
    );
}

#[tokio::test]
async fn an_apply_the_server_stopped_in_the_middle_of_is_rolled_back_at_start() {
    let state = state();
    let id = stage(&state, "works-council").await;
    state.begin_apply(&id, &operator(), None).await.unwrap();
    let midway = governance(&state);
    assert_eq!(state_of(&midway, &id), ConfigRevLifecycle::Applying);
    assert_eq!(midway.current.privacy_profile, "works-council");

    state.recover_interrupted_apply().await;

    let after = governance(&state);
    assert_eq!(state_of(&after, &id), ConfigRevLifecycle::RolledBack);
    assert_eq!(state_of(&after, "cfg-rev-1"), ConfigRevLifecycle::Applied);
    assert_eq!(after.current.privacy_profile, "standard");
    let history = state.operator_audit_entries().unwrap();
    let entry = history
        .iter()
        .find(|entry| entry.kind == KIND_AUTO_ROLLED_BACK)
        .expect("the recovery is audited");
    assert!(
        entry.summary.contains("server stopped"),
        "{}",
        entry.summary
    );

    state.recover_interrupted_apply().await;
    let rolled_back = state
        .operator_audit_entries()
        .unwrap()
        .iter()
        .filter(|entry| entry.kind == KIND_AUTO_ROLLED_BACK)
        .count();
    assert_eq!(rolled_back, 1, "nothing is left to recover the second time");
}

#[tokio::test]
async fn a_second_apply_is_refused_while_one_is_applying() {
    let state = state();
    let first = stage(&state, "works-council").await;
    state.begin_apply(&first, &operator(), None).await.unwrap();
    let second = stage(&state, "standard").await;

    let refused = state
        .apply_config_revision(&second, &operator(), None)
        .await
        .unwrap_err();

    assert!(format!("{refused:?}").contains(&first), "{refused:?}");
    assert_eq!(
        state_of(&governance(&state), &first),
        ConfigRevLifecycle::Applying
    );
}

#[tokio::test(start_paused = true)]
async fn a_target_that_does_not_report_in_time_has_failed() {
    let reports = gather_reports(
        OPERATOR_TARGETS.iter(),
        Duration::from_secs(30),
        |probe| async move {
            match probe {
                TargetProbe::EventLake => pending().await,
                _ => Ok("fine".to_owned()),
            }
        },
    )
    .await;

    let failed: Vec<_> = reports.iter().filter_map(TargetReport::failure).collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].name, "Event lake");
    assert!(failed[0].reason.contains("30 second apply timeout"));
}

#[tokio::test]
async fn reap_expired_apply_rolls_back_only_past_deadline() {
    let state = state();
    let id = stage(&state, "works-council").await;
    state.begin_apply(&id, &operator(), None).await.unwrap();

    state.reap_expired_apply().await;
    assert_eq!(
        state_of(&governance(&state), &id),
        ConfigRevLifecycle::Applying,
        "an active apply before its deadline must stay applying"
    );

    let past = Timestamp::now()
        .checked_sub(SignedDuration::from_secs(1))
        .unwrap()
        .to_string();
    state
        .mutate_governance_with_ceiling(None, |op| {
            let slot = op
                .revisions
                .iter_mut()
                .find(|r| r.revision_id == id)
                .unwrap();
            slot.apply_deadline_at = Some(past.clone());
            Ok((
                (),
                OperatorAuditSpec {
                    actor: SERVER_ACTOR.to_owned(),
                    kind: "operator.test".to_owned(),
                    summary: "age deadline".to_owned(),
                    target: id.clone(),
                },
            ))
        })
        .await
        .unwrap();

    state.reap_expired_apply().await;
    let after = governance(&state);
    assert_eq!(state_of(&after, &id), ConfigRevLifecycle::RolledBack);
    assert_eq!(state_of(&after, "cfg-rev-1"), ConfigRevLifecycle::Applied);
}

#[tokio::test]
async fn recover_interrupted_apply_compares_parsed_timestamps_across_offsets() {
    let state = state();
    let id = stage(&state, "works-council").await;
    state.begin_apply(&id, &operator(), None).await.unwrap();
    let mut base = governance(&state);
    let mut earlier_lex_later = base
        .revisions
        .iter()
        .find(|r| r.revision_id == "cfg-rev-1")
        .unwrap()
        .clone();
    earlier_lex_later.revision_id = "cfg-rev-offset-older".to_owned();
    earlier_lex_later.config.revision_id = "cfg-rev-offset-older".to_owned();
    earlier_lex_later.state = ConfigRevLifecycle::Superseded;
    // 10:30+02:00 is 08:30Z, which is earlier than 09:00Z despite sorting higher lexicographically.
    earlier_lex_later.applied_at = Some("2026-01-01T10:30:00+02:00".to_owned());
    if let Some(applying) = base.revisions.iter_mut().find(|r| r.revision_id == id) {
        applying.previous_revision_id = None;
    }
    if let Some(prev) = base
        .revisions
        .iter_mut()
        .find(|r| r.revision_id == "cfg-rev-1")
    {
        prev.applied_at = Some("2026-01-01T09:00:00Z".to_owned());
    }
    base.revisions.push(earlier_lex_later);
    let idx = base
        .revisions
        .iter()
        .position(|r| r.revision_id == id)
        .unwrap();
    let picked = find_previous_revision_index(&base.revisions, &base.revisions[idx]).unwrap();
    assert_eq!(base.revisions[picked].revision_id, "cfg-rev-1");
}
