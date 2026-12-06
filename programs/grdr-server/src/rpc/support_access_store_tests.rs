// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where support access is stored and recorded: the operator realm's `operator_kv` and its one
//! audit chain, never an organisation's rows; reads that run at once; what the organisation sees.

use std::sync::Arc;

use axum::http::StatusCode;
use futures_util::future::join_all;
use grdr_model::AuditEntry;
use grdr_ports::operator_namespaces::{
    OPERATOR_AUDIT, OPERATOR_AUDIT_HWM, SUPPORT_GRANTS, SUPPORT_READS, SUPPORT_SETTINGS,
};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

use super::support_access_tests::{
    CONSOLE, approved, call, grant_id, operator_rpc, organisation_log, owner_decides, planes,
    planes_on, read_audit, read_overview,
};
use crate::store::kv::{DurableKv, Expect};
use crate::store::support_access_store::find_grant;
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
        assert!(!status.is_success(), "record {index} gone: {status}");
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
        assert!(!status.is_success(), "record {index} gone: {status}");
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
        assert_eq!(rows(tenant, namespace), 0, "{namespace} in the tenant rows");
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
    let operator: Vec<_> = planes
        .state
        .operator_audit_entries()
        .unwrap()
        .into_iter()
        .filter(|r| r.target == grant)
        .collect();
    assert_eq!(operator.len(), 2, "the operator chain keeps its own record");
}

#[tokio::test]
async fn support_records_leave_the_organisation_log_by_age_only() {
    let mut state = AppState::init(StorageBackend::Memory, false).unwrap();
    let mut limits = (*state.limits).clone();
    limits.server.operator.support_record_retention_days = 30;
    state.limits = Arc::new(limits);
    let entry = |n: u32, kind: &str, age_days: i64| AuditEntry {
        id: format!("aud_{kind}_{n}"),
        timestamp: Timestamp::now()
            .checked_sub(SignedDuration::from_hours(age_days * 24))
            .unwrap(),
        kind: kind.to_owned(),
        actor: "opr_alice".into(),
        summary: format!("record {n}"),
        target: "sgr_1".into(),
    };
    state
        .audit_endpoint("device.enrolled", "acc_admin", "dev_1", "enrolled")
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
