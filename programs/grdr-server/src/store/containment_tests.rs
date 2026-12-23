// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Containment records: one per target, delivered per device, confirmed by the device, expired
//! and reported by the sweep (issue #411, design/18).

use axum::Router;
use grdr_model::SigningKeypairExt as _;
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND};
use grdr_model::{
    ActionAttempt, ActionClass, ContainmentAck, ContainmentAction, ContainmentRecord,
    ContainmentState, ControlPoint, DeviceCheckinRequest, DeviceCheckinResponse, InstallProfile,
    KeyPurpose, KillScope, ReleaseContainmentInput, SetContainmentInput,
};
use grdr_wire::device_request::CHECKIN_PATH;
use jiff::{SignedDuration, Timestamp};

use super::{AppState, StorageBackend};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalKind};
use crate::device_auth_tests::TestEndpoint;
use crate::routes;

struct Fleet {
    state: AppState,
    app: Router,
}

impl Fleet {
    fn new() -> Self {
        let state = AppState::init(StorageBackend::Memory, false)
            .unwrap()
            .with_placed_fleet_key();
        let app = routes::build_router(state.clone(), None);
        Self { state, app }
    }

    async fn device(&self, label: &str) -> TestEndpoint {
        let ep = TestEndpoint::named(&self.state, label);
        ep.enrol(&self.app, &self.state, label).await;
        ep
    }

    async fn check_in(
        &self,
        ep: &TestEndpoint,
        acks: Vec<ContainmentAck>,
    ) -> DeviceCheckinResponse {
        let request = ep.endpoint_request(&self.state, CHECKIN_PATH, b"{}");
        self.state
            .checkin_device(
                &request,
                DeviceCheckinRequest {
                    device_id: Some(ep.id.clone()),
                    hostname: "host".into(),
                    os: "linux".into(),
                    arch: "x86_64".into(),
                    install_profile: InstallProfile::Protected,
                    daemon_version: "0.1.0".into(),
                    hook_effective: true,
                    agents: Vec::new(),
                    mcp_servers: Vec::new(),
                    artifacts: Vec::new(),
                    user_id: None,
                    user_display: None,
                    device_public_key: Some(ep.key.public_info_for(&KeyPurpose::DEVICE_REPORTED)),
                    last_refusal: None,
                    server_tls: None,
                    leaving: false,
                    inventory_delta: None,
                    containment_acks: acks,
                },
                Timestamp::now(),
            )
            .await
            .expect("check-in")
    }

    async fn freeze(&self, scope: KillScope, target: &str) -> ContainmentRecord {
        self.state
            .set_containment_as(
                &responder(),
                SetContainmentInput {
                    action: ContainmentAction::Freeze,
                    scope,
                    target_id: target.into(),
                    reason: "drill".into(),
                    duration_minutes: Some(60),
                },
            )
            .await
            .expect("set containment")
    }

    async fn has_delivery_finding(&self, record_id: &str) -> bool {
        let guard = self.state.inner.read().await;
        guard
            .findings
            .iter()
            .any(|finding| finding.target == record_id)
    }

    async fn records(&self) -> Vec<ContainmentRecord> {
        self.state.list_containments_for(DEFAULT_TENANT).await
    }

    async fn record(&self, id: &str) -> ContainmentRecord {
        self.records()
            .await
            .into_iter()
            .find(|record| record.id == id)
            .expect("record listed")
    }
}

fn responder() -> AuthContext {
    AuthContext {
        principal_id: "responder@acme.example".into(),
        tenant_id: DEFAULT_TENANT.into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["responder".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    }
}

fn after(start: Timestamp, seconds: i64) -> Timestamp {
    start
        .checked_add(SignedDuration::from_secs(seconds))
        .expect("timestamp")
}

fn ids(reply: &DeviceCheckinResponse) -> Vec<&str> {
    reply.containments.iter().map(|r| r.id.as_str()).collect()
}

fn attempt(device_id: &str, session_id: &str) -> ActionAttempt {
    ActionAttempt {
        id: format!("att-{device_id}-{session_id}"),
        session_id: session_id.into(),
        device_id: device_id.into(),
        device_name: "host".into(),
        agent_name: "agent".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: "echo hi".into(),
        summary: "run".into(),
        timestamp: Timestamp::now(),
        ..Default::default()
    }
}

#[tokio::test]
async fn two_freezes_are_two_records_and_each_device_receives_only_its_own() {
    let fleet = Fleet::new();
    let (a, b) = (fleet.device("dev-a").await, fleet.device("dev-b").await);
    let rec_a = fleet.freeze(KillScope::Device, &a.id).await;
    let rec_b = fleet.freeze(KillScope::Device, &b.id).await;

    assert_eq!(fleet.records().await.len(), 2);
    assert_eq!(
        ids(&fleet.check_in(&a, Vec::new()).await),
        [rec_a.id.as_str()]
    );
    assert_eq!(
        ids(&fleet.check_in(&b, Vec::new()).await),
        [rec_b.id.as_str()]
    );

    fleet
        .state
        .release_containment_as(
            &responder(),
            ReleaseContainmentInput {
                id: rec_a.id.clone(),
                reason: "cleared".into(),
            },
        )
        .await
        .expect("release");
    assert!(fleet.check_in(&a, Vec::new()).await.containments.is_empty());
    assert_eq!(
        ids(&fleet.check_in(&b, Vec::new()).await),
        [rec_b.id.as_str()]
    );
    assert!(matches!(
        fleet.record(&rec_a.id).await.state,
        ContainmentState::Released { .. }
    ));
    assert_eq!(
        fleet.record(&rec_b.id).await.state,
        ContainmentState::Pending
    );
}

#[tokio::test]
async fn a_device_confirmation_moves_its_record_to_in_force_with_the_device_time() {
    let fleet = Fleet::new();
    let (a, b) = (fleet.device("dev-a").await, fleet.device("dev-b").await);
    let record = fleet.freeze(KillScope::Organisation, "*").await;
    let enforced_at = Timestamp::now()
        .checked_sub(SignedDuration::from_secs(2))
        .unwrap();

    fleet
        .check_in(
            &a,
            vec![ContainmentAck {
                record_id: record.id.clone(),
                enforced_at,
            }],
        )
        .await;
    let held = fleet.record(&record.id).await;
    assert_eq!(held.state, ContainmentState::InForce { enforced_at });
    assert!(held.is_acknowledged_by(&a.id));

    let own = fleet.check_in(&a, Vec::new()).await;
    assert!(own.containments[0].is_acknowledged_by(&a.id));
    let other = fleet.check_in(&b, Vec::new()).await;
    assert!(
        !other.containments[0].is_acknowledged_by(&b.id),
        "another device's confirmation does not confirm this one"
    );
    assert!(
        other.containments[0].device_acks.is_empty(),
        "a reply never lists the rest of the fleet"
    );
}

#[tokio::test]
async fn a_confirmation_for_a_record_the_device_does_not_hold_is_ignored() {
    let fleet = Fleet::new();
    let (a, b) = (fleet.device("dev-a").await, fleet.device("dev-b").await);
    let record = fleet.freeze(KillScope::Device, &a.id).await;
    fleet
        .check_in(
            &b,
            vec![ContainmentAck {
                record_id: record.id.clone(),
                enforced_at: Timestamp::now(),
            }],
        )
        .await;
    assert_eq!(
        fleet.record(&record.id).await.state,
        ContainmentState::Pending
    );
}

#[tokio::test]
async fn session_scope_reaches_only_devices_running_that_session() {
    let fleet = Fleet::new();
    let (a, b) = (fleet.device("dev-a").await, fleet.device("dev-b").await);
    {
        let mut guard = fleet.state.inner.write().await;
        guard.record_session_device(DEFAULT_TENANT, "sess-1", &a.id, None);
        guard.record_session_device(DEFAULT_TENANT, "sess-2", &a.id, None);
        guard.record_session_device(DEFAULT_TENANT, "sess-3", &b.id, None);
        guard.attempts.push(attempt(&a.id, "sess-1"));
        guard.attempts.push(attempt(&a.id, "sess-2"));
        guard.attempts.push(attempt(&b.id, "sess-3"));
    }
    let record = fleet.freeze_session("sess-1").await;
    assert_eq!(
        ids(&fleet.check_in(&a, Vec::new()).await),
        [record.id.as_str()]
    );
    assert!(fleet.check_in(&b, Vec::new()).await.containments.is_empty());
}

impl Fleet {
    async fn freeze_session(&self, session: &str) -> ContainmentRecord {
        self.state
            .inner
            .write()
            .await
            .respond
            .session_orgs
            .insert(session.into(), DEFAULT_TENANT.into());
        self.freeze(KillScope::Session, session).await
    }
}

#[tokio::test]
async fn a_record_nobody_confirms_raises_one_finding_per_silent_device() {
    let fleet = Fleet::new();
    let (a, b) = (fleet.device("dev-a").await, fleet.device("dev-b").await);
    let record = fleet.freeze(KillScope::Organisation, "*").await;
    fleet
        .check_in(
            &a,
            vec![ContainmentAck {
                record_id: record.id.clone(),
                enforced_at: Timestamp::now(),
            }],
        )
        .await;

    let bound = i64::try_from(fleet.state.limits.uplink.schedule.kill_delivery_max_s).unwrap();
    let within = after(record.issued_at, bound);
    fleet.state.sweep_containments(within).await.unwrap();
    assert!(!fleet.has_delivery_finding(&record.id).await);

    let past = after(record.issued_at, bound.saturating_add(1));
    fleet.state.sweep_containments(past).await.unwrap();
    fleet.state.sweep_containments(past).await.unwrap();
    let guard = fleet.state.inner.read().await;
    let raised: Vec<_> = guard
        .findings
        .iter()
        .filter(|finding| finding.target == record.id)
        .collect();
    assert_eq!(raised.len(), 1, "one Finding, raised once");
    assert_eq!(raised[0].device_id, b.id);
}

#[tokio::test]
async fn an_expired_freeze_is_marked_expired_audited_and_no_longer_delivered() {
    let fleet = Fleet::new();
    let a = fleet.device("dev-a").await;
    let record = fleet
        .state
        .set_containment_as(
            &responder(),
            SetContainmentInput {
                action: ContainmentAction::Freeze,
                scope: KillScope::Device,
                target_id: a.id.clone(),
                reason: "short".into(),
                duration_minutes: Some(1),
            },
        )
        .await
        .unwrap();

    let before = after(record.issued_at, 59);
    fleet.state.sweep_containments(before).await.unwrap();
    assert!(fleet.record(&record.id).await.state.is_open());

    let later = after(record.issued_at, 61);
    fleet.state.sweep_containments(later).await.unwrap();
    assert!(matches!(
        fleet.record(&record.id).await.state,
        ContainmentState::Expired { .. }
    ));
    let guard = fleet.state.inner.read().await;
    assert!(
        guard
            .audit
            .iter()
            .any(|entry| entry.kind == "containment.expired" && entry.target == record.id)
    );
}

#[tokio::test]
async fn setting_a_target_again_replaces_its_record_and_says_so() {
    let fleet = Fleet::new();
    let a = fleet.device("dev-a").await;
    let first = fleet.freeze(KillScope::Device, &a.id).await;
    let second = fleet
        .state
        .set_containment_as(
            &responder(),
            SetContainmentInput {
                action: ContainmentAction::Kill,
                scope: KillScope::Device,
                target_id: a.id.clone(),
                reason: "worse".into(),
                duration_minutes: None,
            },
        )
        .await
        .unwrap();

    assert!(matches!(
        fleet.record(&first.id).await.state,
        ContainmentState::Released { .. }
    ));
    assert_eq!(fleet.check_in(&a, Vec::new()).await.containments.len(), 1);
    let guard = fleet.state.inner.read().await;
    let line = guard
        .audit
        .iter()
        .find(|entry| entry.target == second.id)
        .expect("audit line for the new record");
    assert!(line.summary.contains(&first.id), "{}", line.summary);
}

#[tokio::test]
async fn refuses_a_freeze_without_a_duration_a_foreign_target_and_an_unknown_release() {
    let fleet = Fleet::new();
    let a = fleet.device("dev-a").await;
    let no_duration = fleet
        .state
        .set_containment_as(
            &responder(),
            SetContainmentInput {
                action: ContainmentAction::Freeze,
                scope: KillScope::Device,
                target_id: a.id.clone(),
                reason: "x".into(),
                duration_minutes: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(no_duration.code, grdr_model::error::CODE_INVALID_INPUT);

    let mut foreign = responder();
    foreign.tenant_id = "org-elsewhere".into();
    let foreign_target = fleet
        .state
        .set_containment_as(
            &foreign,
            SetContainmentInput {
                action: ContainmentAction::Kill,
                scope: KillScope::Organisation,
                target_id: DEFAULT_TENANT.into(),
                reason: "x".into(),
                duration_minutes: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(foreign_target.code, CODE_NOT_FOUND);

    let unknown = fleet
        .state
        .release_containment_as(
            &responder(),
            ReleaseContainmentInput {
                id: "cnt_missing".into(),
                reason: "x".into(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(unknown.http_status(), axum::http::StatusCode::NOT_FOUND);
    assert!(fleet.records().await.is_empty());
}

#[tokio::test]
async fn session_containment_survives_attempts_ring_eviction_and_covers_root_lineage() {
    let fleet = Fleet::new();
    let (a, b) = (fleet.device("dev-a").await, fleet.device("dev-b").await);
    let now = Timestamp::now();
    {
        let mut guard = fleet.state.inner.write().await;
        let child = attempt(&a.id, "sess-child");
        let mut receipt = grdr_core::policy::evaluate(&child, &[], &[], &[], now);
        receipt.root_session_id = Some("sess-root".into());
        super::decision_state::record_attempt_and_receipt(&mut guard, child, receipt, now);
        for i in 0..super::MAX_RETAINED_EVENTS.saturating_add(10) {
            let noise = attempt(&b.id, &format!("sess-noise-{i}"));
            let noise_receipt = grdr_core::policy::evaluate(&noise, &[], &[], &[], now);
            super::decision_state::record_attempt_and_receipt(
                &mut guard,
                noise,
                noise_receipt,
                now,
            );
        }
        assert!(
            !guard
                .attempts
                .iter()
                .any(|entry| entry.session_id == "sess-child"),
            "original attempt must be evicted from the retained ring"
        );
    }

    let root_record = fleet.freeze_session("sess-root").await;
    let child_record = fleet.freeze_session("sess-child").await;
    let reply_a = fleet.check_in(&a, Vec::new()).await;
    assert_eq!(
        ids(&reply_a),
        [child_record.id.as_str(), root_record.id.as_str()]
    );
    assert!(fleet.check_in(&b, Vec::new()).await.containments.is_empty());

    fleet
        .check_in(
            &a,
            vec![ContainmentAck {
                record_id: root_record.id.clone(),
                enforced_at: now,
            }],
        )
        .await;
    assert!(matches!(
        fleet.record(&root_record.id).await.state,
        ContainmentState::InForce { .. }
    ));

    let bound = i64::try_from(fleet.state.limits.uplink.schedule.kill_delivery_max_s).unwrap();
    fleet
        .state
        .sweep_containments(after(child_record.issued_at, bound.saturating_add(1)))
        .await
        .unwrap();
    let guard = fleet.state.inner.read().await;
    let child_findings: Vec<_> = guard
        .findings
        .iter()
        .filter(|finding| finding.target == child_record.id)
        .collect();
    assert_eq!(child_findings.len(), 1);
    assert_eq!(child_findings[0].device_id, a.id);
}

#[tokio::test]
async fn rejects_wildcard_target_on_device_and_session_scopes() {
    let fleet = Fleet::new();
    for scope in [KillScope::Device, KillScope::Session] {
        let err = fleet
            .state
            .set_containment_as(
                &responder(),
                SetContainmentInput {
                    action: ContainmentAction::Freeze,
                    scope,
                    target_id: "*".into(),
                    reason: "wildcard".into(),
                    duration_minutes: Some(15),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, CODE_INVALID_INPUT);
    }
    assert!(fleet.records().await.is_empty());
}

#[tokio::test]
async fn refuses_replacing_active_kill_with_freeze() {
    let fleet = Fleet::new();
    let dev = fleet.device("dev-kill").await;
    let kill = fleet
        .state
        .set_containment_as(
            &responder(),
            SetContainmentInput {
                action: ContainmentAction::Kill,
                scope: KillScope::Device,
                target_id: dev.id.clone(),
                reason: "incident".into(),
                duration_minutes: None,
            },
        )
        .await
        .expect("kill");
    let err = fleet
        .state
        .set_containment_as(
            &responder(),
            SetContainmentInput {
                action: ContainmentAction::Freeze,
                scope: KillScope::Device,
                target_id: dev.id.clone(),
                reason: "downgrade".into(),
                duration_minutes: Some(30),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, CODE_CONFLICT);
    assert!(fleet.record(&kill.id).await.state.is_open());
}

#[tokio::test]
async fn release_containment_checks_scope_under_lock() {
    let fleet = Fleet::new();
    let org_freeze = fleet.freeze(KillScope::Organisation, "*").await;
    let mut scoped_only = responder();
    scoped_only.roles = vec!["analyst".into()];
    let err = fleet
        .state
        .release_containment_as(
            &scoped_only,
            ReleaseContainmentInput {
                id: org_freeze.id.clone(),
                reason: "unauthorised".into(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.http_status(), axum::http::StatusCode::FORBIDDEN);
    assert!(fleet.record(&org_freeze.id).await.state.is_open());
}

#[tokio::test]
async fn ingest_batch_session_containment_survives_attempts_ring_eviction() {
    let fleet = Fleet::new();
    let (a, b) = (fleet.device("dev-a").await, fleet.device("dev-b").await);
    let now = Timestamp::now();
    let mut target_attempt = attempt(&a.id, "sess-batch-child");
    target_attempt.id = "att-batch-child".into();
    let mut target_receipt = grdr_core::policy::evaluate(&target_attempt, &[], &[], &[], now);
    target_receipt.root_session_id = Some("sess-batch-root".into());
    a.key
        .sign_receipt(&mut target_receipt)
        .expect("sign receipt");
    let proof_a = a.endpoint_request(&fleet.state, grdr_wire::device_request::INGEST_PATH, b"{}");
    fleet
        .state
        .ingest_batch(
            &proof_a,
            grdr_model::BatchEventsInput {
                device_id: a.id.clone(),
                attempts: vec![target_attempt],
                receipts: vec![target_receipt],
            },
        )
        .await
        .expect("ingest target batch");

    let filler: Vec<ActionAttempt> = (0..super::MAX_RETAINED_EVENTS.saturating_add(10))
        .map(|i| {
            let mut item = attempt(&b.id, &format!("sess-fill-{i}"));
            item.id = format!("att-fill-{i}");
            item
        })
        .collect();
    let proof_b = b.endpoint_request(&fleet.state, grdr_wire::device_request::INGEST_PATH, b"{}");
    fleet
        .state
        .ingest_batch(
            &proof_b,
            grdr_model::BatchEventsInput {
                device_id: b.id.clone(),
                attempts: filler,
                receipts: Vec::new(),
            },
        )
        .await
        .expect("ingest filler batch");
    assert!(
        !fleet
            .state
            .inner
            .read()
            .await
            .attempts
            .iter()
            .any(|entry| entry.session_id == "sess-batch-child")
    );

    let child_freeze = fleet.freeze_session("sess-batch-child").await;
    let root_freeze = fleet.freeze_session("sess-batch-root").await;
    let reply_a = fleet.check_in(&a, Vec::new()).await;
    assert_eq!(
        ids(&reply_a),
        [root_freeze.id.as_str(), child_freeze.id.as_str()]
    );
    assert!(fleet.check_in(&b, Vec::new()).await.containments.is_empty());

    fleet
        .check_in(
            &a,
            vec![ContainmentAck {
                record_id: child_freeze.id.clone(),
                enforced_at: now,
            }],
        )
        .await;
    assert!(matches!(
        fleet.record(&child_freeze.id).await.state,
        ContainmentState::InForce { .. }
    ));
}

#[tokio::test]
async fn sweep_prunes_session_devices_for_orgs_without_containments() {
    let fleet = Fleet::new();
    {
        let mut guard = fleet.state.inner.write().await;
        guard.record_session_device("org-idle", "sess-stale", "dev-stale", None);
        assert!(guard.session_devices_by_org.contains_key("org-idle"));
        assert!(!guard.containments_by_org.contains_key("org-idle"));
    }
    fleet
        .state
        .sweep_containments(Timestamp::now())
        .await
        .unwrap();
    assert!(
        !fleet
            .state
            .inner
            .read()
            .await
            .session_devices_by_org
            .contains_key("org-idle")
    );
}

#[tokio::test]
async fn shared_mode_never_assigns_unowned_devices_to_default_tenant() {
    let fleet = Fleet::new();
    let unassigned = fleet.device("dev-unassigned").await;
    let org_record = fleet.freeze(KillScope::Organisation, "*").await;
    let device_record = fleet.freeze(KillScope::Device, &unassigned.id).await;
    let session_record = fleet.freeze_session("sess-unowned").await;
    let mut guard = fleet.state.inner.write().await;
    guard.respond.device_orgs.remove(&unassigned.id);
    guard.record_session_device(DEFAULT_TENANT, "sess-unowned", &unassigned.id, None);
    for record in [&org_record, &device_record, &session_record] {
        assert!(
            super::containment_delivery::expected_devices(&guard, DEFAULT_TENANT, record, false)
                .is_empty(),
            "shared mode must exclude unassigned device for scope {:?}",
            record.scope
        );
        assert_eq!(
            super::containment_delivery::expected_devices(&guard, DEFAULT_TENANT, record, true),
            [unassigned.id.as_str()],
            "local mode keeps unassigned device under DEFAULT_TENANT for scope {:?}",
            record.scope
        );
    }
}
