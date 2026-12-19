// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where support access is stored and recorded: the operator realm's `operator_kv` and its one
//! audit chain, never an organisation's rows; reads that run at once; what the organisation sees.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::http::StatusCode;
use futures_util::future::join_all;
use grdr_model::AuditEntry;
use grdr_ports::operator_namespaces::{
    OPERATOR_ACCESS_AUDIT, OPERATOR_AUDIT, OPERATOR_AUDIT_HWM, SUPPORT_GRANTS,
    SUPPORT_PENDING_AUDIT, SUPPORT_QUOTAS, SUPPORT_READS, SUPPORT_SETTINGS,
};
use grdr_proto::api::operator_support::RequestSupportAccessRequest;
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

use super::support_access_tests::{
    CONSOLE, approved, call, dave_opens, grant_id, operator_rpc, organisation_log, owner_decides,
    planes, planes_on, read_audit, read_overview, request,
};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT};
use crate::store::kv::{DurableKv, Expect, KvError};
use crate::store::support_access::{
    Approval, Decision, GrantKind, GrantLifecycle, SupportGrantRecord,
};
use crate::store::support_access_audit::CODE_SUPPORT_AUDIT_MISSING;
use crate::store::support_access_ops::OperatorCall;
use crate::store::support_access_store::{
    RequesterQuota, SupportSettings, all_grants, find_grant, insert_grant, put_settings,
    read_tally, replace_grant, restore_grant, settings,
};
use crate::store::support_policy::{Caller, CallerKind, SecondFactor};
use crate::store::{AppState, StorageBackend};

const OPERATOR_NAMESPACES: [&str; 5] = [
    SUPPORT_GRANTS,
    SUPPORT_SETTINGS,
    SUPPORT_READS,
    OPERATOR_AUDIT,
    OPERATOR_AUDIT_HWM,
];

/// Every row the handle holds in `namespace`.
fn rows(kv: &DurableKv, namespace: &str) -> usize {
    kv.list::<Value>(namespace, "").unwrap().len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reads_running_at_once_under_one_grant_all_succeed_and_all_count() {
    let planes = planes().await;
    let grant = approved(&planes).await;
    let version = find_grant(&planes.state.operator_kv, &grant)
        .unwrap()
        .version;
    let reads = (0..6).map(|n| {
        let (planes, grant) = (&planes, grant.as_str());
        async move {
            if n % 2 == 0 {
                read_overview(planes, "alice", grant).await
            } else {
                read_audit(planes, "alice", grant).await
            }
        }
    });
    for status in join_all(reads).await {
        assert_eq!(status, StatusCode::OK);
    }
    let stored = find_grant(&planes.state.operator_kv, &grant).unwrap();
    let counts: u32 = stored.record.reads.values().map(|tally| tally.count).sum();
    assert_eq!(counts, 6, "no read was lost");
    assert_eq!(stored.version, version, "reads never change the grant");
    let read_records = |log: Vec<Value>| {
        log.into_iter()
            .filter(|e| e["kind"] == "support.access.read")
            .count()
    };
    let raced = read_records(organisation_log(&planes).await);
    assert!(
        (2..=6).contains(&raced),
        "each kind of read is recorded, racing reads at most once each: {raced}"
    );
    for _ in 0..4 {
        assert_eq!(
            read_overview(&planes, "alice", &grant).await,
            StatusCode::OK
        );
        assert_eq!(read_audit(&planes, "alice", &grant).await, StatusCode::OK);
    }
    assert_eq!(
        read_records(organisation_log(&planes).await),
        raced,
        "once a read is recorded, later reads only count"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owner_revokes_while_the_holder_keeps_reading() {
    let planes = planes().await;
    let grant = approved(&planes).await;
    let reads = (0..20).map(|_| read_overview(&planes, "alice", &grant));
    let (revoked, _) = tokio::join!(owner_decides(&planes, "Revoke", &grant), join_all(reads));
    assert_eq!(revoked.0, StatusCode::OK, "{}", revoked.1);
    assert_eq!(revoked.1["grant"]["state"], "revoked");
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::FORBIDDEN
    );
}

/// Writes the stored operator audit ledger back with one record taken out.
fn drop_ledger_record(state: &AppState, index: usize) {
    let stored = state
        .operator_kv
        .get::<Value>(OPERATOR_AUDIT, "entries")
        .unwrap()
        .unwrap();
    let mut ledger = stored.value;
    ledger["entries"].as_array_mut().unwrap().remove(index);
    state
        .operator_kv
        .put(
            OPERATOR_AUDIT,
            "entries",
            Expect::Version(stored.version),
            &ledger,
        )
        .unwrap();
}

#[tokio::test]
async fn a_chain_missing_its_newest_or_a_middle_record_refuses_every_support_change() {
    for index in [0, 1] {
        let planes = planes().await;
        let grant = grant_id(&planes, "alice", "support").await;
        grant_id(&planes, "alice", "support").await;
        grant_id(&planes, "alice", "support").await;
        drop_ledger_record(&planes.state, index);
        assert!(planes.state.operator_audit_entries().is_err());

        let (status, _) = owner_decides(&planes, "Approve", &grant).await;
        assert_eq!(
            status,
            StatusCode::PRECONDITION_FAILED,
            "record {index} gone: {status}"
        );
        let stored = find_grant(&planes.state.operator_kv, &grant).unwrap();
        assert!(
            stored.record.is_pending(Timestamp::now()),
            "record {index} gone: the approval was undone"
        );
        assert_eq!(
            read_overview(&planes, "alice", &grant).await,
            StatusCode::FORBIDDEN
        );
        let (status, _) =
            super::support_access_tests::request(&planes, "carol", "support", 0).await;
        assert_eq!(
            status,
            StatusCode::PRECONDITION_FAILED,
            "record {index} gone: {status}"
        );
    }
}

#[tokio::test]
async fn support_rows_stay_out_of_the_organisation_rows_on_a_relational_store() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-server-support-realm-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let planes = planes_on(StorageBackend::Disk(dir.clone())).await;
    let grant = approved(&planes).await;
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::OK
    );
    let (status, body) = call(
        &planes.console,
        &format!("{CONSOLE}UpdateSupportAccessSettings"),
        "admin-token",
        json!({"breakGlassAllowed": false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let operator = &planes.state.operator_kv;
    assert_eq!(rows(operator, SUPPORT_GRANTS), 1);
    assert_eq!(rows(operator, SUPPORT_SETTINGS), 1);
    assert_eq!(rows(operator, SUPPORT_READS), 1);
    assert_eq!(rows(operator, OPERATOR_AUDIT), 1);
    let tenant = &planes.state.kv;
    for namespace in OPERATOR_NAMESPACES {
        assert!(
            matches!(
                tenant.list::<Value>(namespace, ""),
                Err(KvError::Storage(ref err)) if err.code == grdr_model::error::CODE_POLICY_DENIED
            ),
            "{namespace} must be refused through the tenant KV handle"
        );
    }
    let storage = planes.state.storage.as_deref().unwrap();
    for namespace in OPERATOR_NAMESPACES {
        assert!(
            storage.kv_list(namespace).unwrap().is_empty(),
            "{namespace} in the organisation's relational rows"
        );
        assert!(
            grdr_ports::operator_namespaces::is_operator_only_namespace(namespace),
            "{namespace} is catalogued as operator-only, so migration never copies it to tenant_kv"
        );
    }
    assert!(
        organisation_log(&planes)
            .await
            .iter()
            .any(|e| e["kind"] == "support.access.approved"),
        "the organisation keeps its own copy"
    );
    drop(planes);

    let reopened = AppState::init(StorageBackend::Disk(dir), false).unwrap();
    assert!(find_grant(&reopened.operator_kv, &grant).is_ok());
    assert!(find_grant(&reopened.kv, &grant).is_err());
}

#[tokio::test]
async fn the_organisation_never_sees_the_operator_ticket_or_reason() {
    let planes = planes().await;
    let mut live = planes.state.live_tx.subscribe();
    let grant = grant_id(&planes, "alice", "break_glass").await;
    let (status, _) = operator_rpc(
        &planes,
        "alice",
        "EndSupportAccess",
        json!({"grantId": grant}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let leaks = |text: &str| text.contains("SUP-1042") || text.contains("Device check-ins fail");
    let log = organisation_log(&planes).await;
    let support: Vec<&Value> = log
        .iter()
        .filter(|e| {
            e["kind"]
                .as_str()
                .is_some_and(|k| k.starts_with("support."))
        })
        .collect();
    assert_eq!(support.len(), 2);
    for entry in support {
        assert!(!leaks(entry["summary"].as_str().unwrap()), "{entry}");
    }
    let mut events = 0;
    while let Ok(event) = live.try_recv() {
        if event.event.topic == "support.access" {
            events += 1;
            assert!(!leaks(&event.event.summary), "{}", event.event.summary);
        }
    }
    assert_eq!(events, 2);
    for finding in planes.state.inner.read().await.findings.iter() {
        assert!(!leaks(&finding.summary), "{}", finding.summary);
    }
    let operator = planes
        .state
        .operator_audit_entries()
        .unwrap()
        .iter()
        .filter(|r| r.target == grant)
        .count();
    assert_eq!(operator, 2, "the operator chain keeps its own record");
}

#[tokio::test]
async fn support_records_leave_the_organisation_log_by_age_only() {
    let mut state = AppState::init(StorageBackend::Memory, false).unwrap();
    let mut limits = (*state.limits).clone();
    limits.server.operator.support_record_retention_days = 30;
    state.limits = Arc::new(limits);
    let entry = |n: u32, kind: &str, age_days: i64| AuditEntry {
        id: format!("aud_{kind}_{n}"),
        org_id: None,
        timestamp: Timestamp::now()
            .checked_sub(SignedDuration::from_hours(age_days * 24))
            .unwrap(),
        kind: kind.to_owned(),
        actor: "opr_alice".into(),
        actor_kind: grdr_model::AuditActorKind::Person,
        acting_as: None,
        repeat_count: None,
        summary: format!("record {n}"),
        target: "sgr_1".into(),
        policy_change: None,
    };
    state
        .audit_endpoint(
            "device.enrolled",
            &crate::store::AuditActor::person("acc_admin"),
            "dev_1",
            "enrolled",
        )
        .await
        .unwrap();
    state
        .append_support_audit(entry(0, "support.access.approved", 31))
        .await
        .unwrap();
    state
        .append_support_audit(entry(1, "support.break_glass.opened", 29))
        .await
        .unwrap();
    for n in 2..2_500 {
        state
            .append_support_audit(entry(n, "support.access.requested", 0))
            .await
            .unwrap();
    }
    let log = state.audit_snapshot(&*state.inner.read().await).unwrap();
    let support: Vec<_> = log
        .iter()
        .filter(|e| e.kind.starts_with("support."))
        .collect();
    assert_eq!(support.len(), 2_499, "no count cap drops a support record");
    assert!(
        support
            .iter()
            .any(|e| e.kind == "support.break_glass.opened"),
        "a record inside the retention window stays"
    );
    assert!(
        !support.iter().any(|e| e.kind == "support.access.approved"),
        "a record past the retention window goes"
    );
    assert!(log.iter().any(|e| e.kind == "device.enrolled"));
}

#[tokio::test]
async fn only_the_owner_allows_break_glass_again() {
    let planes = planes().await;
    let settings = format!("{CONSOLE}UpdateSupportAccessSettings");
    let (status, _) = call(
        &planes.console,
        &settings,
        "admin-token",
        json!({"breakGlassAllowed": false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &planes.console,
        &settings,
        "owner-token",
        json!({"breakGlassAllowed": true}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a bearer token never allows it"
    );
    let (status, body) = planes
        .owner
        .post(
            &planes.console,
            &settings,
            &json!({"breakGlassAllowed": true}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["breakGlassAllowed"], true);
}

#[tokio::test]
async fn narrowing_changes_always_land_and_reads_refuse_when_chain_or_org_log_breaks() {
    let planes = planes().await;
    let grant_revoke = approved(&planes).await;
    assert_eq!(
        read_overview(&planes, "alice", &grant_revoke).await,
        StatusCode::OK
    );
    let stored = find_grant(&planes.state.operator_kv, &grant_revoke).unwrap();
    assert!(
        read_tally(&planes.state.operator_kv, &stored, "overview")
            .unwrap()
            .unwrap()
            .recorded
    );
    let grant_deny = grant_id(&planes, "alice", "support").await;
    let grant_withdraw = grant_id(&planes, "alice", "break_glass").await;
    let grant_bg_revoke = grant_id(&planes, "alice", "break_glass").await;
    assert_eq!(
        dave_opens(&planes, &grant_bg_revoke).await.0,
        StatusCode::OK
    );

    drop_ledger_record(&planes.state, 0);
    assert!(planes.state.operator_audit_entries().is_err());

    let overview_status = read_overview(&planes, "alice", &grant_revoke).await;
    assert_eq!(
        overview_status,
        StatusCode::PRECONDITION_FAILED,
        "subsequent already-recorded read must verify the chain too: {overview_status}"
    );
    let audit_status = read_audit(&planes, "alice", &grant_revoke).await;
    assert_eq!(
        audit_status,
        StatusCode::PRECONDITION_FAILED,
        "{audit_status}"
    );
    assert_eq!(
        read_tally(&planes.state.operator_kv, &stored, "overview")
            .unwrap()
            .unwrap()
            .count,
        1,
        "refused reads must not bump the read count"
    );
    let (approve_status, approve_body) = owner_decides(&planes, "Approve", &grant_deny).await;
    assert_eq!(
        approve_status,
        StatusCode::PRECONDITION_FAILED,
        "widening approval still fails closed on a broken chain: {approve_body}"
    );
    assert_eq!(
        approve_body["code"], "failed_precondition",
        "{approve_body}"
    );

    let (status, revoked) = owner_decides(&planes, "Revoke", &grant_revoke).await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["grant"]["state"], "revoked");

    let (status, denied) = owner_decides(&planes, "Deny", &grant_deny).await;
    assert_eq!(status, StatusCode::OK, "{denied}");
    assert_eq!(denied["grant"]["state"], "denied");

    let (status, withdrawn) = operator_rpc(
        &planes,
        "alice",
        "EndSupportAccess",
        json!({"grantId": grant_withdraw}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    assert_eq!(withdrawn["grant"]["state"], "withdrawn");

    let (status, bg_revoked) = operator_rpc(
        &planes,
        "dave",
        "RevokeBreakGlass",
        json!({"grantId": grant_bg_revoke}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{bg_revoked}");
    assert_eq!(bg_revoked["grant"]["state"], "revoked");

    let (status, body) = planes
        .owner
        .post(
            &planes.console,
            &format!("{CONSOLE}UpdateSupportAccessSettings"),
            &json!({"breakGlassAllowed": false}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(rows(&planes.state.operator_kv, SUPPORT_PENDING_AUDIT), 5);
    let org_log = organisation_log(&planes).await;
    for target in [
        grant_revoke.as_str(),
        grant_deny.as_str(),
        grant_withdraw.as_str(),
        grant_bg_revoke.as_str(),
        DEFAULT_TENANT,
    ] {
        assert!(
            org_log.iter().any(|e| e["target"] == target
                && matches!(
                    e["kind"].as_str(),
                    Some(k) if k.ends_with(".revoked")
                        || k.ends_with(".denied")
                        || k.ends_with(".withdrawn")
                        || k == "support.settings.updated"
                )),
            "organisation log still received narrowing record for {target}"
        );
    }

    let planes = super::support_access_tests::planes().await;
    let mut live = planes.state.live_tx.subscribe();
    let active_support = approved(&planes).await;
    let active_bg = grant_id(&planes, "alice", "break_glass").await;
    assert_eq!(dave_opens(&planes, &active_bg).await.0, StatusCode::OK);

    planes
        .state
        .operator_kv
        .fail_writes_in(Some(OPERATOR_AUDIT));
    planes
        .state
        .fail_support_audit
        .store(true, Ordering::SeqCst);

    let (status, revoked) = owner_decides(&planes, "Revoke", &active_support).await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["grant"]["state"], "revoked");

    let (status, settings_body) = planes
        .owner
        .post(
            &planes.console,
            &format!("{CONSOLE}UpdateSupportAccessSettings"),
            &json!({"breakGlassAllowed": false}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{settings_body}");
    assert_eq!(settings_body["breakGlassAllowed"], false);
    let bg_after = find_grant(&planes.state.operator_kv, &active_bg).unwrap();
    assert!(matches!(
        bg_after.record.lifecycle,
        GrantLifecycle::Revoked { .. }
    ));

    let mut saw_missing_code = false;
    while let Ok(event) = live.try_recv() {
        if event.event.summary.contains(CODE_SUPPORT_AUDIT_MISSING) {
            saw_missing_code = true;
        }
    }
    assert!(saw_missing_code, "missing audit record is reported live");
    assert_eq!(rows(&planes.state.operator_kv, SUPPORT_PENDING_AUDIT), 3);

    planes.state.operator_kv.fail_writes_in(None);
    planes
        .state
        .fail_support_audit
        .store(false, Ordering::SeqCst);

    let recovered_org = organisation_log(&planes).await;
    assert_eq!(
        rows(&planes.state.operator_kv, SUPPORT_PENDING_AUDIT),
        0,
        "reading the audit log flushes queued narrowing records once logs recover"
    );
    let recovered_op = planes.state.operator_audit_entries().unwrap();
    assert!(
        recovered_op
            .iter()
            .any(|r| r.kind == "support.access.revoked" && r.target == active_support)
    );
    assert!(
        recovered_op
            .iter()
            .any(|r| r.kind == "support.settings.updated" && r.target == DEFAULT_TENANT)
    );
    assert!(
        recovered_op
            .iter()
            .any(|r| r.kind == "support.break_glass.revoked" && r.target == active_bg)
    );
    assert!(
        recovered_org
            .iter()
            .any(|e| e["kind"] == "support.access.revoked" && e["target"] == active_support)
    );
    assert!(
        recovered_org
            .iter()
            .any(|e| e["kind"] == "support.settings.updated" && e["target"] == DEFAULT_TENANT)
    );
    assert!(
        recovered_org
            .iter()
            .any(|e| e["kind"] == "support.break_glass.revoked" && e["target"] == active_bg)
    );
}

#[tokio::test]
async fn fail_closed_commits_write_intent_first_and_abort_on_failure() {
    let planes = planes().await;
    let bg = grant_id(&planes, "alice", "break_glass").await;
    let findings_before = planes.state.inner.read().await.findings.len();

    planes
        .state
        .operator_kv
        .fail_writes_in(Some(SUPPORT_GRANTS));
    let (status, _) = dave_opens(&planes, &bg).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{status}");
    planes.state.operator_kv.fail_writes_in(None);

    let stored = find_grant(&planes.state.operator_kv, &bg).unwrap();
    assert!(stored.record.is_pending(Timestamp::now()));
    assert_eq!(
        planes.state.inner.read().await.findings.len(),
        findings_before,
        "failed grant write withdrew the break-glass opened Finding"
    );
    let op_entries = planes.state.operator_audit_entries().unwrap();
    let intent = op_entries
        .iter()
        .find(|r| r.kind == "support.break_glass.opened" && r.target == bg)
        .expect("failed commit wrote intent first");
    assert!(
        op_entries
            .iter()
            .any(|r| r.kind == "operator.change.aborted" && r.target == intent.id),
        "failed commit recorded abort referencing intent"
    );

    planes
        .state
        .fail_support_audit
        .store(true, Ordering::SeqCst);
    let (status, _) = dave_opens(&planes, &bg).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{status}");
    planes
        .state
        .fail_support_audit
        .store(false, Ordering::SeqCst);

    let stored = find_grant(&planes.state.operator_kv, &bg).unwrap();
    assert!(stored.record.is_pending(Timestamp::now()));
    assert_eq!(
        planes.state.inner.read().await.findings.len(),
        findings_before
    );
    assert!(
        !organisation_log(&planes)
            .await
            .iter()
            .any(|e| e["kind"] == "support.break_glass.opened" && e["target"] == bg)
    );

    planes
        .state
        .operator_kv
        .fail_writes_in(Some(OPERATOR_AUDIT));
    let (status, _) = dave_opens(&planes, &bg).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{status}");
    planes.state.operator_kv.fail_writes_in(None);
    assert!(
        find_grant(&planes.state.operator_kv, &bg)
            .unwrap()
            .record
            .is_pending(Timestamp::now())
    );
    assert_eq!(
        planes.state.inner.read().await.findings.len(),
        findings_before
    );

    let (status, _) = planes
        .owner
        .post(
            &planes.console,
            &format!("{CONSOLE}UpdateSupportAccessSettings"),
            &json!({"breakGlassAllowed": false}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    planes
        .state
        .fail_support_audit
        .store(true, Ordering::SeqCst);
    let (status, _) = planes
        .owner
        .post(
            &planes.console,
            &format!("{CONSOLE}UpdateSupportAccessSettings"),
            &json!({"breakGlassAllowed": true}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{status}");
    planes
        .state
        .fail_support_audit
        .store(false, Ordering::SeqCst);

    let cfg = planes
        .state
        .operator_kv
        .get::<SupportSettings>(SUPPORT_SETTINGS, DEFAULT_TENANT)
        .unwrap()
        .unwrap()
        .value;
    assert!(!cfg.break_glass_allowed);
    let op_entries = planes.state.operator_audit_entries().unwrap();
    let setting_intent = op_entries
        .iter()
        .find(|r| r.kind == "support.settings.updated" && r.target == DEFAULT_TENANT)
        .expect("settings widening wrote intent first");
    assert!(
        op_entries
            .iter()
            .any(|r| r.kind == "operator.change.aborted" && r.target == setting_intent.id)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_cannot_exceed_open_or_daily_caps() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-server-support-quota-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let state = AppState::init(StorageBackend::Disk(dir), false).unwrap();
    let op_auth = AuthContext {
        principal_id: "opr_alice".into(),
        tenant_id: crate::bff::OPERATOR_TENANT.into(),
        plane: AuthPlane::Operator,
        kind: crate::auth::PrincipalKind::Person,
        roles: vec!["support-staff".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    };
    let req = RequestSupportAccessRequest {
        org_id: DEFAULT_TENANT.into(),
        kind: "support".into(),
        ticket_ref: "SUP-555".into(),
        reason: "Investigating concurrent quota".into(),
        duration_hours: 4,
    };
    let fire = |count: usize| {
        let futs = (0..count).map(|_| {
            let state = state.clone();
            let auth = &op_auth;
            let req = &req;
            async move {
                state
                    .request_support_access(
                        OperatorCall {
                            auth,
                            caller: Caller {
                                kind: CallerKind::Person,
                                factor: SecondFactor::Passkey { age_s: 10 },
                            },
                        },
                        req,
                    )
                    .await
            }
        });
        join_all(futs)
    };

    let open_cap =
        usize::try_from(state.limits.server.operator.support_pending_per_requester).unwrap();
    let daily_cap = usize::try_from(
        state
            .limits
            .server
            .operator
            .support_requests_per_requester_day,
    )
    .unwrap();
    let first_wave: Vec<_> = fire(12).await.into_iter().filter_map(Result::ok).collect();
    assert_eq!(first_wave.len(), open_cap);
    let quota = state
        .operator_kv
        .get::<RequesterQuota>(SUPPORT_QUOTAS, "opr_alice")
        .unwrap()
        .unwrap()
        .value;
    assert!(quota.in_flight.is_empty());

    let popped = first_wave.first().unwrap().grant_id.clone();
    state
        .end_support_access(
            OperatorCall {
                auth: &op_auth,
                caller: Caller {
                    kind: CallerKind::Person,
                    factor: SecondFactor::Passkey { age_s: 10 },
                },
            },
            &popped,
        )
        .await
        .unwrap();
    let held_slot = RequesterQuota {
        in_flight: vec![crate::store::support_access_store::InFlightRequest {
            grant_id: "sgr_other_worker_inflight".into(),
            reserved_at: Timestamp::now(),
        }],
    };
    let quota_ver = state
        .operator_kv
        .get::<RequesterQuota>(SUPPORT_QUOTAS, "opr_alice")
        .unwrap()
        .unwrap()
        .version;
    state
        .operator_kv
        .put(
            SUPPORT_QUOTAS,
            "opr_alice",
            Expect::Version(quota_ver),
            &held_slot,
        )
        .unwrap();
    assert!(
        state
            .request_support_access(
                OperatorCall {
                    auth: &op_auth,
                    caller: Caller {
                        kind: CallerKind::Person,
                        factor: SecondFactor::Passkey { age_s: 10 },
                    },
                },
                &req,
            )
            .await
            .is_err(),
        "an in-flight slot reserved by another worker counts toward open_cap"
    );
    let quota_ver = state
        .operator_kv
        .get::<RequesterQuota>(SUPPORT_QUOTAS, "opr_alice")
        .unwrap()
        .unwrap()
        .version;
    state
        .operator_kv
        .put(
            SUPPORT_QUOTAS,
            "opr_alice",
            Expect::Version(quota_ver),
            &RequesterQuota::default(),
        )
        .unwrap();

    for grant in first_wave.iter().skip(1) {
        state
            .end_support_access(
                OperatorCall {
                    auth: &op_auth,
                    caller: Caller {
                        kind: CallerKind::Person,
                        factor: SecondFactor::Passkey { age_s: 10 },
                    },
                },
                &grant.grant_id,
            )
            .await
            .unwrap();
    }

    let second_wave: Vec<_> = fire(12).await.into_iter().filter_map(Result::ok).collect();
    assert_eq!(second_wave.len(), daily_cap - open_cap);
    assert_eq!(rows(&state.operator_kv, SUPPORT_GRANTS), daily_cap);
}

#[tokio::test]
async fn turning_break_glass_off_immediately_forbids_reads_and_approvals() {
    let planes = planes().await;
    let active_bg = grant_id(&planes, "alice", "break_glass").await;
    assert_eq!(dave_opens(&planes, &active_bg).await.0, StatusCode::OK);
    let pending_bg = grant_id(&planes, "alice", "break_glass").await;
    assert_eq!(
        read_overview(&planes, "alice", &active_bg).await,
        StatusCode::OK
    );

    let seen = planes
        .state
        .operator_kv
        .get::<SupportSettings>(SUPPORT_SETTINGS, DEFAULT_TENANT)
        .unwrap()
        .map(|v| v.version);
    put_settings(
        &planes.state.operator_kv,
        DEFAULT_TENANT,
        seen,
        &SupportSettings {
            break_glass_allowed: false,
        },
    )
    .unwrap();

    assert_eq!(
        read_overview(&planes, "alice", &active_bg).await,
        StatusCode::FORBIDDEN,
        "break_glass_allowed=false ends read access even before the grant closes"
    );
    assert_eq!(
        read_audit(&planes, "alice", &active_bg).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        dave_opens(&planes, &pending_bg).await.0,
        StatusCode::FORBIDDEN
    );

    let (status, active_list) = call(
        &planes.console,
        &format!("{CONSOLE}ListActiveSupportAccess"),
        "viewer-token",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        active_list["grants"].as_array().is_none_or(Vec::is_empty),
        "{active_list}"
    );

    let (status, body) = planes
        .owner
        .post(
            &planes.console,
            &format!("{CONSOLE}UpdateSupportAccessSettings"),
            &json!({"breakGlassAllowed": false}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(matches!(
        find_grant(&planes.state.operator_kv, &active_bg)
            .unwrap()
            .record
            .lifecycle,
        GrantLifecycle::Revoked { .. }
    ));
    assert!(matches!(
        find_grant(&planes.state.operator_kv, &pending_bg)
            .unwrap()
            .record
            .lifecycle,
        GrantLifecycle::Denied(_)
    ));

    let (status, _) = planes
        .owner
        .post(
            &planes.console,
            &format!("{CONSOLE}UpdateSupportAccessSettings"),
            &json!({"breakGlassAllowed": true}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let bg_raced = grant_id(&planes, "alice", "break_glass").await;
    assert_eq!(dave_opens(&planes, &bg_raced).await.0, StatusCode::OK);
    let bg_second = grant_id(&planes, "alice", "break_glass").await;
    assert_eq!(dave_opens(&planes, &bg_second).await.0, StatusCode::OK);

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_worker = stop.clone();
    let kv_worker = planes.state.operator_kv.clone();
    let raced_id = bg_raced.clone();
    let racer = tokio::spawn(async move {
        let mut n = 0u64;
        while !stop_worker.load(Ordering::Relaxed) {
            if let Ok(stored) = find_grant(&kv_worker, &raced_id)
                && !stored.record.is_finished(Timestamp::now())
            {
                let mut mutated = stored.record.clone();
                n = n.saturating_add(1);
                mutated.ticket_ref = format!("SUP-{n}");
                let _ = replace_grant(&kv_worker, &stored, &mutated);
            }
            tokio::task::yield_now().await;
        }
    });
    tokio::task::yield_now().await;

    let (status, body) = planes
        .owner
        .post(
            &planes.console,
            &format!("{CONSOLE}UpdateSupportAccessSettings"),
            &json!({"breakGlassAllowed": false}),
            true,
        )
        .await;
    stop.store(true, Ordering::Relaxed);
    let _ = racer.await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["breakGlassAllowed"], false);
    assert_eq!(
        read_overview(&planes, "alice", &bg_raced).await,
        StatusCode::FORBIDDEN,
        "even if a raced grant stayed open, turning break-glass off immediately blocks reads"
    );
    assert!(matches!(
        find_grant(&planes.state.operator_kv, &bg_second)
            .unwrap()
            .record
            .lifecycle,
        GrantLifecycle::Revoked { .. }
    ));
}

#[tokio::test]
async fn support_retention_prunes_on_read_and_post_commit_prune_error_does_not_fail_request() {
    let mut state = AppState::init(StorageBackend::Memory, false).unwrap();
    let mut limits = (*state.limits).clone();
    limits.server.operator.support_record_retention_days = 30;
    state.limits = Arc::new(limits);

    let old_ts = Timestamp::now()
        .checked_sub(SignedDuration::from_hours(31 * 24))
        .unwrap();
    let fresh_ts = Timestamp::now()
        .checked_sub(SignedDuration::from_hours(2 * 24))
        .unwrap();
    {
        let mut guard = state.inner.write().await;
        guard.audit.push(AuditEntry {
            id: "aud_old_support".into(),
            org_id: None,
            timestamp: old_ts,
            kind: "support.access.approved".into(),
            actor: "acc_owner".into(),
            actor_kind: grdr_model::AuditActorKind::Person,
            acting_as: None,
            repeat_count: None,
            summary: "old".into(),
            target: "sgr_old".into(),
            policy_change: None,
        });
        guard.audit.push(AuditEntry {
            id: "aud_fresh_support".into(),
            org_id: None,
            timestamp: fresh_ts,
            kind: "support.break_glass.opened".into(),
            actor: "opr_dave".into(),
            actor_kind: grdr_model::AuditActorKind::Person,
            acting_as: None,
            repeat_count: None,
            summary: "fresh".into(),
            target: "sgr_fresh".into(),
            policy_change: None,
        });
        guard.audit.push(AuditEntry {
            id: "aud_old_device".into(),
            org_id: None,
            timestamp: old_ts,
            kind: "device.enrolled".into(),
            actor: "acc_admin".into(),
            actor_kind: grdr_model::AuditActorKind::Person,
            acting_as: None,
            repeat_count: None,
            summary: "device".into(),
            target: "dev_1".into(),
            policy_change: None,
        });
    }
    insert_grant(
        &state.operator_kv,
        &SupportGrantRecord {
            id: "sgr_expired_ended".into(),
            org_id: DEFAULT_TENANT.into(),
            kind: GrantKind::Support,
            ticket_ref: "SUP-1".into(),
            reason: "old".into(),
            requested_by: "opr_alice".into(),
            requested_at: old_ts,
            duration_hours: 4,
            lifecycle: GrantLifecycle::Revoked {
                approval: Approval {
                    by: "acc_owner".into(),
                    at: old_ts,
                    expires_at: old_ts.checked_add(SignedDuration::from_hours(4)).unwrap(),
                },
                ended: Decision {
                    by: "acc_owner".into(),
                    at: old_ts,
                },
            },
            reads: Default::default(),
        },
    )
    .unwrap();

    state.prune_support_retention().await;
    assert!(
        find_grant(&state.operator_kv, "sgr_expired_ended").is_err(),
        "old ended grant is pruned without any new support request"
    );
    let ids: Vec<_> = state
        .inner
        .read()
        .await
        .audit
        .iter()
        .map(|e| e.id.clone())
        .collect();
    assert!(!ids.contains(&"aud_old_support".to_owned()));
    assert!(ids.contains(&"aud_fresh_support".to_owned()));
    assert!(ids.contains(&"aud_old_device".to_owned()));

    let planes = planes().await;
    let old_key = format!("{DEFAULT_TENANT}/sgr_old_with_tally");
    insert_grant(
        &planes.state.operator_kv,
        &SupportGrantRecord {
            id: "sgr_old_with_tally".into(),
            org_id: DEFAULT_TENANT.into(),
            kind: GrantKind::Support,
            ticket_ref: "SUP-2".into(),
            reason: "old".into(),
            requested_by: "opr_carol".into(),
            requested_at: old_ts,
            duration_hours: 4,
            lifecycle: GrantLifecycle::Withdrawn(Decision {
                by: "opr_carol".into(),
                at: old_ts,
            }),
            reads: Default::default(),
        },
    )
    .unwrap();
    planes
        .state
        .operator_kv
        .put(
            SUPPORT_READS,
            &format!("{old_key}/overview"),
            Expect::Absent,
            &crate::store::support_access::ReadTally {
                count: 1,
                first_at: old_ts,
                last_at: old_ts,
                recorded: true,
            },
        )
        .unwrap();
    planes.state.operator_kv.fail_writes_in(Some(SUPPORT_READS));
    let (status, body) = request(&planes, "alice", "support", 0).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "post-commit prune error must not fail committed request: {body}"
    );
    let created = body["grant"]["grantId"].as_str().unwrap();
    assert!(find_grant(&planes.state.operator_kv, created).is_ok());
}

#[test]
fn api_error_maps_audit_tamper_store_io_corrupt_and_unreachable_codes() {
    use axum::body::to_bytes;
    use grdr_model::CodedError;
    use grdr_model::error::{
        CODE_DAEMON_UNREACHABLE, CODE_POLICY_STEP_UP, CODE_STORE_CORRUPT, CODE_STORE_IO,
    };

    use crate::connect_error::{ApiError, WireEncoding, encode_connect_error};
    use crate::store::CODE_OPERATOR_AUDIT_TAMPERED;

    let cases = [
        (
            CODE_OPERATOR_AUDIT_TAMPERED,
            StatusCode::PRECONDITION_FAILED,
            "failed_precondition",
        ),
        (CODE_STORE_IO, StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        (
            CODE_STORE_CORRUPT,
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
        ),
        (
            CODE_DAEMON_UNREACHABLE,
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
        ),
        (
            CODE_POLICY_STEP_UP,
            StatusCode::BAD_REQUEST,
            "invalid_argument",
        ),
    ];

    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async {
        for (grdr_code, want_status, want_connect_code) in cases {
            let err = ApiError::from_coded(CodedError::new(grdr_code, "detail", "next step"));
            let response = encode_connect_error(WireEncoding::Json, "req-test", &err);
            assert_eq!(response.status(), want_status, "{grdr_code}");
            let bytes = to_bytes(response.into_body(), 16 * 1024)
                .await
                .expect("body bytes");
            let json: Value = serde_json::from_slice(&bytes).expect("json error");
            assert_eq!(json["code"], want_connect_code, "{grdr_code}: {json}");
        }
    });
}

#[tokio::test]
async fn sensitive_read_attributes_customer_organisation_and_grant_identifier() {
    let planes = planes().await;
    let grant = approved(&planes).await;

    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::OK
    );
    assert_eq!(read_audit(&planes, "alice", &grant).await, StatusCode::OK);

    let records = planes
        .state
        .operator_access_records(DEFAULT_TENANT)
        .unwrap();
    assert_eq!(records.len(), 2);
    for record in &records {
        assert_eq!(record.organisation, DEFAULT_TENANT);
        assert_eq!(record.principal, "opr_alice");
        assert_eq!(record.target, grant);
    }

    let raw = planes
        .state
        .operator_kv
        .list::<Value>(OPERATOR_ACCESS_AUDIT, "")
        .unwrap();
    assert_eq!(raw.len(), 2);
    for (key, _) in &raw {
        assert!(key.starts_with(&format!("{DEFAULT_TENANT}/")), "{key}");
    }
    assert!(
        planes
            .state
            .operator_access_records(crate::bff::OPERATOR_TENANT)
            .unwrap()
            .is_empty()
    );
    assert!(
        planes
            .state
            .access_records(DEFAULT_TENANT)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn refused_sensitive_read_on_access_audit_failure_leaves_read_state_clean_for_retry() {
    let planes = planes().await;
    let grant = approved(&planes).await;
    let mut live = planes.state.live_tx.subscribe();
    while live.try_recv().is_ok() {}

    planes
        .state
        .operator_kv
        .fail_writes_in(Some(OPERATOR_ACCESS_AUDIT));
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        read_audit(&planes, "alice", &grant).await,
        StatusCode::INTERNAL_SERVER_ERROR
    );

    assert_eq!(rows(&planes.state.operator_kv, SUPPORT_READS), 0);
    let org_reads = organisation_log(&planes)
        .await
        .into_iter()
        .filter(|e| e["kind"].as_str().is_some_and(|k| k.ends_with(".read")))
        .count();
    assert_eq!(org_reads, 0);
    let op_entries = planes
        .state
        .operator_audit_entries()
        .unwrap()
        .iter()
        .filter(|e| e.kind.ends_with(".read"))
        .count();
    assert_eq!(op_entries, 0);
    assert!(
        live.try_recv().is_err(),
        "refused read must not emit live SSE"
    );

    planes.state.operator_kv.fail_writes_in(None);
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::OK
    );
    assert_eq!(read_audit(&planes, "alice", &grant).await, StatusCode::OK);

    let stored = find_grant(&planes.state.operator_kv, &grant).unwrap();
    for what in ["overview", "audit_log"] {
        let tally = read_tally(&planes.state.operator_kv, &stored, what)
            .unwrap()
            .unwrap();
        assert_eq!(tally.count, 1, "{what}");
        assert!(tally.recorded, "{what}");
    }
    let org_reads_after = organisation_log(&planes)
        .await
        .into_iter()
        .filter(|e| e["kind"] == "support.access.read")
        .count();
    assert_eq!(org_reads_after, 2);
    assert!(live.try_recv().is_ok());

    planes
        .state
        .operator_kv
        .fail_writes_in(Some(OPERATOR_ACCESS_AUDIT));
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let tally_after_second_fail = read_tally(&planes.state.operator_kv, &stored, "overview")
        .unwrap()
        .unwrap();
    assert_eq!(tally_after_second_fail.count, 1);
}

#[tokio::test]
async fn failed_support_read_commit_rolls_back_operator_access_audit() {
    let planes = planes().await;
    let grant = approved(&planes).await;

    planes
        .state
        .fail_support_audit
        .store(true, Ordering::SeqCst);
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(
        planes
            .state
            .operator_access_records(DEFAULT_TENANT)
            .unwrap()
            .is_empty()
    );
    assert_eq!(rows(&planes.state.operator_kv, SUPPORT_READS), 0);

    planes
        .state
        .fail_support_audit
        .store(false, Ordering::SeqCst);

    let planes = super::support_access_tests::planes().await;
    let grant = approved(&planes).await;
    planes.state.operator_kv.fail_writes_in(Some(SUPPORT_READS));
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(
        planes
            .state
            .operator_access_records(DEFAULT_TENANT)
            .unwrap()
            .is_empty()
    );
    assert!(
        planes
            .state
            .operator_audit_entries()
            .unwrap()
            .iter()
            .all(|e| !e.kind.ends_with(".read")),
        "failed SUPPORT_READS commit must not write support.*.read into operator audit log"
    );
    assert_eq!(
        organisation_log(&planes)
            .await
            .into_iter()
            .filter(|e| e["kind"].as_str().is_some_and(|k| k.ends_with(".read")))
            .count(),
        0,
        "failed SUPPORT_READS commit must not write support.*.read into organisation audit log"
    );
    assert_eq!(rows(&planes.state.operator_kv, SUPPORT_READS), 0);

    planes.state.operator_kv.fail_writes_in(None);
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::OK
    );
    assert_eq!(
        planes
            .state
            .operator_access_records(DEFAULT_TENANT)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        planes
            .state
            .operator_audit_entries()
            .unwrap()
            .iter()
            .filter(|e| e.kind == "support.access.read")
            .count(),
        1
    );
    assert_eq!(
        organisation_log(&planes)
            .await
            .into_iter()
            .filter(|e| e["kind"] == "support.access.read")
            .count(),
        1
    );

    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::OK
    );
    assert_eq!(
        planes
            .state
            .operator_audit_entries()
            .unwrap()
            .iter()
            .filter(|e| e.kind == "support.access.read")
            .count(),
        1,
        "subsequent read after retry must not duplicate operator audit entry"
    );
    assert_eq!(
        organisation_log(&planes)
            .await
            .into_iter()
            .filter(|e| e["kind"] == "support.access.read")
            .count(),
        1,
        "subsequent read after retry must not duplicate organisation audit entry"
    );
}

#[tokio::test]
async fn failed_operator_audit_during_first_support_read_restores_tally_cleanly() {
    let planes = planes().await;
    let grant = approved(&planes).await;

    planes
        .state
        .operator_kv
        .fail_writes_in(Some(OPERATOR_AUDIT));
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(rows(&planes.state.operator_kv, SUPPORT_READS), 0);
    assert!(
        planes
            .state
            .operator_access_records(DEFAULT_TENANT)
            .unwrap()
            .is_empty()
    );

    planes.state.operator_kv.fail_writes_in(None);
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::OK
    );
    let stored = find_grant(&planes.state.operator_kv, &grant).unwrap();
    let tally = read_tally(&planes.state.operator_kv, &stored, "overview")
        .unwrap()
        .unwrap();
    assert_eq!(tally.count, 1);
    assert!(tally.recorded);
}

#[tokio::test]
async fn restore_grant_delete_on_none_is_version_guarded() {
    let kv = DurableKv::new_operator(None).unwrap();
    let now = Timestamp::now();
    let initial = SupportGrantRecord {
        id: "sgr_version_guard".into(),
        org_id: DEFAULT_TENANT.into(),
        kind: GrantKind::Support,
        ticket_ref: "SUP-99".into(),
        reason: "versioned delete check".into(),
        requested_by: "opr_alice".into(),
        requested_at: now,
        duration_hours: 4,
        lifecycle: GrantLifecycle::Pending {
            until: now.checked_add(SignedDuration::from_hours(24)).unwrap(),
        },
        reads: Default::default(),
    };
    let written = insert_grant(&kv, &initial).unwrap();
    let mut advanced = initial.clone();
    advanced.lifecycle = GrantLifecycle::Active(Approval {
        by: "acc_owner".into(),
        at: now,
        expires_at: now.checked_add(SignedDuration::from_hours(4)).unwrap(),
    });
    let updated = replace_grant(&kv, &written, &advanced).unwrap().unwrap();
    assert_eq!(updated.version, 2);

    let err = restore_grant(&kv, &written, None).unwrap_err();
    assert_eq!(err.reason(), "PRECONDITION_CONFLICT");

    let persisted = find_grant(&kv, "sgr_version_guard").unwrap();
    assert_eq!(persisted.version, 2);
    assert!(matches!(
        persisted.record.lifecycle,
        GrantLifecycle::Active(_)
    ));
}

fn person_auth(principal_id: &str, tenant_id: &str, plane: AuthPlane) -> AuthContext {
    let role = match plane {
        AuthPlane::Console => "owner",
        AuthPlane::Operator => "platform-operator",
        AuthPlane::Device => "",
    };
    AuthContext {
        principal_id: principal_id.into(),
        tenant_id: tenant_id.into(),
        plane,
        kind: crate::auth::PrincipalKind::Person,
        roles: if role.is_empty() {
            Vec::new()
        } else {
            vec![role.into()]
        },
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_disable_break_glass_retries_cas_and_closes_all_open_grants() {
    let planes = planes().await;
    let grant_a = grant_id(&planes, "alice", "break_glass").await;
    let grant_b = grant_id(&planes, "carol", "break_glass").await;

    let owner_auth = person_auth("acc_owner", DEFAULT_TENANT, AuthPlane::Console);
    let callers = (0..6).map(|_| {
        let state = planes.state.clone();
        let owner_auth = owner_auth.clone();
        async move {
            let caller = Caller {
                kind: CallerKind::Person,
                factor: SecondFactor::None,
            };
            state
                .update_support_access_settings(&owner_auth, caller, false)
                .await
        }
    });
    for res in join_all(callers).await {
        let allowed = res.expect("concurrent disable calls must CAS-retry without 409 conflict");
        assert!(!allowed);
    }
    let (_, cfg) = settings(&planes.state.operator_kv, DEFAULT_TENANT).unwrap();
    assert!(!cfg.break_glass_allowed);

    let now = Timestamp::now();
    for id in [grant_a, grant_b] {
        let g = find_grant(&planes.state.operator_kv, &id).unwrap();
        assert!(
            matches!(g.record.lifecycle, GrantLifecycle::Denied(_)),
            "grant {id} must be Denied, found {:?}",
            g.record.lifecycle
        );
        assert!(g.record.is_finished(now));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_break_glass_request_and_disable_never_leaves_pending_grant_or_live_finding() {
    for round in 0..8 {
        let planes = planes().await;
        let state_req = planes.state.clone();
        let state_dis = planes.state.clone();

        let staff_auth = person_auth(
            "opr_alice",
            crate::bff::OPERATOR_TENANT,
            AuthPlane::Operator,
        );
        let owner_auth = person_auth("acc_owner", DEFAULT_TENANT, AuthPlane::Console);
        let req = RequestSupportAccessRequest {
            org_id: DEFAULT_TENANT.into(),
            kind: "break_glass".into(),
            ticket_ref: format!("INC-RACE-{round}"),
            reason: "Concurrent request vs disable".into(),
            duration_hours: 0,
        };

        let req_fut = async move {
            let caller = Caller {
                kind: CallerKind::Person,
                factor: SecondFactor::None,
            };
            state_req
                .request_support_access(
                    OperatorCall {
                        auth: &staff_auth,
                        caller,
                    },
                    &req,
                )
                .await
        };
        let dis_fut = async move {
            let caller = Caller {
                kind: CallerKind::Person,
                factor: SecondFactor::None,
            };
            state_dis
                .update_support_access_settings(&owner_auth, caller, false)
                .await
        };

        let (req_res, dis_res) = tokio::join!(req_fut, dis_fut);
        assert!(!dis_res.unwrap());

        let now = Timestamp::now();
        for stored in all_grants(&planes.state.operator_kv).unwrap() {
            assert!(
                stored.record.kind != GrantKind::BreakGlass || !stored.record.is_pending(now),
                "round {round}: no pending break-glass grant may survive disable: {:?}",
                stored.record
            );
        }

        // Even if break-glass is turned back on later, no orphaned Pending grant can be approved.
        let enable_caller = Caller {
            kind: CallerKind::Person,
            factor: SecondFactor::Passkey { age_s: 0 },
        };
        let enable_auth = person_auth("acc_owner", DEFAULT_TENANT, AuthPlane::Console);
        assert!(
            planes
                .state
                .update_support_access_settings(&enable_auth, enable_caller, true)
                .await
                .unwrap()
        );

        if let Ok(granted) = req_res {
            let stored = find_grant(&planes.state.operator_kv, &granted.grant_id).unwrap();
            assert!(
                matches!(stored.record.lifecycle, GrantLifecycle::Denied(_)),
                "round {round}: committed grant must have been Denied by disable: {:?}",
                stored.record
            );
            let (st, body) = dave_opens(&planes, &granted.grant_id).await;
            assert_eq!(
                st,
                StatusCode::PRECONDITION_FAILED,
                "round {round}: re-enabling break-glass must not make raced grant approvable: {body}"
            );
        } else {
            let open_bg_findings: Vec<_> = planes
                .state
                .inner
                .read()
                .await
                .findings
                .iter()
                .filter(|f| f.finding_class_other.as_deref() == Some("operator_break_glass"))
                .cloned()
                .collect();
            assert!(
                open_bg_findings.is_empty(),
                "round {round}: rejected break-glass request must not leave a live critical Finding: {open_bg_findings:?}"
            );
        }
    }
}

#[tokio::test]
async fn list_support_grants_activity_honors_max_audit_entries_limit() {
    let mut state = AppState::init(StorageBackend::Memory, false).unwrap();

    for n in 0..210 {
        state
            .record_operator_audit(
                "opr_alice",
                "support.access.read",
                &format!("support activity entry {n}"),
                DEFAULT_TENANT,
            )
            .await
            .unwrap();
    }

    let auth = person_auth(
        "opr_alice",
        crate::bff::OPERATOR_TENANT,
        AuthPlane::Operator,
    );
    let all_listed = state.list_support_grants(&auth).await.unwrap();
    assert_eq!(all_listed.activity.len(), 210);

    let mut limits = (*state.limits).clone();
    limits.server.operator.max_audit_entries = 205;
    state.limits = Arc::new(limits);
    let capped = state.list_support_grants(&auth).await.unwrap();
    assert_eq!(capped.activity.len(), 205);
}
