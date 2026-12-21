// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use grdr_blob::FilesystemBlobStore;
use grdr_comply::{HoldLifecycle, HoldNotice, HoldScope, HoldsLedger, PlaceHoldInput};
use grdr_model::{
    ActionAttempt, ActionClass, ControlPoint, Device, Finding, FindingClass, FindingLifecycle,
    FindingSeverity, InstallProfile, SpanKind,
};
use grdr_ports::{BlobPort as _, OrgId, ProfileKind, SingleCtx, TenantPath};
use grdr_proto::api::operator_organisation::{CANCEL_DELETION, DELETE, GET, RESUME, SUSPEND};
use grdr_server_config::state_layout;
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::organisation::{
    DeletionQuorum, LifecycleChange, Organisation, OrganisationDirectory, OrganisationState,
    OwnerOfRecord,
};
use super::surfaces_comply_seed::ensure_compliance_seeded_for;
use super::users::DirectoryUserRecord;
use super::{AppState, StorageBackend};
use crate::auth::{
    AuthPlane, ConfirmAssertion, DEVICE_INGEST, PrincipalIdentity, ServerSecurityConfig,
};

const PEOPLE: &str = "/grdr.api.tenancy.v1alpha1.UserService/ListUsers";
const FINDINGS: &str = "/grdr.api.response.v1alpha1.ResponseService/ListFindings";
const EXPORT: &str = "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl";
const MUTATION: &str = "/grdr.api.tenancy.v1alpha1.UserService/UpdatePrivacyConfig";
const ORGANISATION_SQLITE_FILES: &[&str] = &[
    state_layout::RELATIONAL_FILE,
    state_layout::JOBS_FILE,
    state_layout::BUS_FILE,
    state_layout::LAKE_CATALOGUE_FILE,
    state_layout::OUTBOX_JOBS_FILE,
];

async fn call(router: &Router, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let raw_bytes = body.to_string().into_bytes();
    let auth = format!("Bearer {token}");
    let src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &auth),
        ("content-type", "application/json"),
    ]);
    let confirm = crate::confirm::test_support::preview_confirm_headers(
        router,
        axum::http::Method::POST,
        path,
        &src,
        &raw_bytes,
    )
    .await;
    let mut builder = Request::post(path)
        .header("content-type", "application/json")
        .header("authorization", &auth);
    for (k, v) in confirm {
        builder = builder.header(k, v);
    }
    let request = builder.body(Body::from(raw_bytes)).unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Adds a second operator, `operator-2`, so a deletion can get its second approval.
pub(crate) fn with_second_operator(mut security: ServerSecurityConfig) -> ServerSecurityConfig {
    security.principal_tokens.insert(
        "operator-2".into(),
        PrincipalIdentity {
            tenant_id: crate::bff::OPERATOR_TENANT.into(),
            principal_id: "opr_second".into(),
            plane: AuthPlane::Operator,
            kind: crate::auth::PrincipalKind::Person,
            roles: vec!["platform-operator".into()],
            assurance: ConfirmAssertion::None,
        },
    );
    security
}

fn open_disk(dir: &Path) -> AppState {
    AppState::init_with_profile(
        ProfileKind::Embedded,
        StorageBackend::Disk(dir.to_path_buf()),
        false,
        Some("Shred Co".into()),
        None,
    )
    .unwrap()
}

async fn seed_tenant_data(app: &AppState, org: &OrgId) {
    let now = Timestamp::now();
    {
        let mut store = app.inner.write().await;
        store.devices.push(Device {
            id: "dev_shred".into(),
            hostname: "shred-host".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            install_profile: InstallProfile::Protected,
            daemon_version: "0.1.0".into(),
            online: true,
            hook_effective: true,
            agents: Vec::new(),
            mcp_servers: Vec::new(),
            artifacts: Vec::new(),
            user_id: Some("usr_shred".into()),
            user_display: Some("Shred User".into()),
            last_seen: now,
            public_key: None,
            last_refusal: None,
        });
        store.user_directory.push(DirectoryUserRecord {
            id: "usr_shred".into(),
            display_name: "Shred User".into(),
            email: "shred@example.test".into(),
            department: "sec".into(),
            idp_source: String::new(),
            pseudonym_id: "p_shred".into(),
        });
        store.findings.push(Finding {
            organisation: Some(org.to_string()),
            id: "fnd_shred".into(),
            session_id: "ses_shred".into(),
            device_id: "dev_shred".into(),
            device_name: "shred-host".into(),
            agent_name: "agent".into(),
            class: FindingClass::Threat,
            finding_class_other: None,
            severity: FindingSeverity::High,
            lifecycle: FindingLifecycle::Open,
            rule_id: None,
            title: "Shred Finding".into(),
            summary: "Pending shred".into(),
            target: "/tmp/secret".into(),
            detected_at: now,
        });
        app.persist_store(&mut store).unwrap();
    }
    let attempt = ActionAttempt {
        id: "att_shred".into(),
        session_id: "ses_shred".into(),
        device_id: "dev_shred".into(),
        device_name: "shred-host".into(),
        agent_name: "agent".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: "echo hi".into(),
        summary: "echo hi".into(),
        timestamp: now,
        user_id: Some("usr_shred".into()),
        user_display: Some("Shred User".into()),
        turn_index: 1,
        span_id: Some("spn_shred".into()),
        parent_span_id: None,
        span_kind: SpanKind::ExecuteTool,
        duration_ms: 5,
        provenance: grdr_model::ProvenanceSource::Observed,
        secondary_actions: Vec::new(),
        skill_used: None,
        compaction: false,
        workload: None,
        attributes: std::collections::BTreeMap::new(),
    };
    app.storage
        .as_ref()
        .unwrap()
        .append_and_commit_event("dev_shred", &serde_json::to_vec(&attempt).unwrap())
        .unwrap();
    let _ = app.flush_lake(now.as_millisecond()).unwrap();
}

async fn set_legal_hold(app: &AppState, org: &OrgId, lifecycle: HoldLifecycle) {
    let now = Timestamp::now();
    let mut store = app.inner.write().await;
    ensure_compliance_seeded_for(&mut store, org.as_str(), now);
    let compliance = store.compliance_mut(org.as_str()).unwrap();
    if compliance.legal_holds.is_empty() {
        let mut ledger = HoldsLedger::default();
        let hold = ledger
            .place_hold(PlaceHoldInput {
                organisation: org.to_string(),
                scope: HoldScope {
                    pseudonyms: vec!["p_shred".into()],
                    session_ids: vec!["ses_shred".into()],
                    incident_id: None,
                    classes: Vec::new(),
                    from: None,
                    to: None,
                },
                matter_ref: "matter-7".into(),
                reason: "litigation".into(),
                created_by: "counsel-a".into(),
                approvers: vec!["counsel-a".into(), "counsel-b".into()],
                created_at: now,
                review_by: Timestamp::from_second(now.as_second() + 86_400).unwrap(),
                notice: HoldNotice::Immediate,
            })
            .unwrap();
        compliance.legal_holds.push(hold);
    }
    for hold in &mut compliance.legal_holds {
        hold.lifecycle = lifecycle;
    }
    app.persist_store(&mut store).unwrap();
}

fn organisation_rows(dir: &Path, org: &OrgId) -> usize {
    ORGANISATION_SQLITE_FILES
        .iter()
        .map(|name| dir.join(name))
        .filter(|path| path.is_file())
        .map(|path| {
            let conn = rusqlite::Connection::open(path).unwrap();
            grdr_rel_sqlite::count_organisation_rows(&conn, org).unwrap()
        })
        .sum()
}

#[tokio::test]
async fn deletion_waits_for_holds_and_the_cancel_window_then_shreds_key_first() {
    let dir = std::env::temp_dir().join(format!("grdr-org-del-{}", uuid::Uuid::now_v7()));
    // Shredding evicts the organisation from every delivery worker in the process, so it must
    // not be the fixture organisation other tests run under.
    std::fs::create_dir_all(&dir).unwrap();
    let own =
        Organisation::new("Shred Co", OwnerOfRecord::Customer, "operator-admin".into()).unwrap();
    OrganisationDirectory::open_embedded(Some(&dir))
        .unwrap()
        .insert_initial(&own)
        .unwrap();
    crate::fleet_key::ensure_online_keys(&dir);
    let app = open_disk(&dir);
    let org = app.org_id().clone();
    assert_eq!(org, own.id);
    seed_tenant_data(&app, &org).await;
    let ctx = SingleCtx::new(org.clone());
    FilesystemBlobStore::open(&dir.join(state_layout::BLOBS_DIR))
        .unwrap()
        .put(
            &ctx,
            &TenantPath::parse(&ctx, "evidence/secret.bin").unwrap(),
            b"tenant-ciphertext",
        )
        .unwrap();
    let tenant_blobs = dir
        .join(state_layout::BLOBS_DIR)
        .join(format!("org={}", org.as_str()));
    assert!(organisation_rows(&dir, &org) > 0);

    let security = with_second_operator(ServerSecurityConfig {
        api_token: Some("console".into()),
        operator_token: Some("operator".into()),
        ..Default::default()
    });
    let operator =
        crate::routes::build_operator_router_with_security(app.clone(), None, security.clone());
    let console = crate::routes::build_console_router_with_security(app.clone(), None, security);
    let endpoint = crate::device_auth_tests::TestEndpoint::named(&app, "dev-shred-endpoint");
    endpoint.enrol(&console, &app, "endpoint-shred").await;
    let delete = json!({"organisationId": org.as_str(), "confirmation": org.as_str()});

    // Missing typed confirmation, and a console credential, are refused.
    let (status, body) = call(
        &operator,
        DELETE,
        "operator",
        json!({"organisationId": org.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.to_string().contains("GRDR-ORG-0003"), "{body}");
    assert_eq!(
        call(&operator, DELETE, "console", delete.clone()).await.0,
        StatusCode::UNAUTHORIZED
    );

    // An active legal hold blocks the request and leaves everything in place. The operator
    // learns how many holds pin the organisation, never which.
    set_legal_hold(&app, &org, HoldLifecycle::Active).await;
    let hold_id = app
        .inner
        .read()
        .await
        .compliance_for(org.as_str())
        .unwrap()
        .legal_holds[0]
        .hold_id
        .clone();
    let (status, body) = call(&operator, DELETE, "operator", delete.clone()).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
    assert!(body.to_string().contains("GRDR-ORG-0002"), "{body}");
    assert!(body.to_string().contains("1 legal hold"), "{body}");
    assert!(!body.to_string().contains(&hold_id), "{body}");
    let record = app.organisation_directory.get(&org).unwrap().unwrap();
    assert_eq!(record.state, OrganisationState::Active);
    assert!(dir.join(state_layout::LAKE_KEK_FILE).is_file());
    assert!(tenant_blobs.is_dir());

    // Released: one operator's request waits for a second operator; asking again alone is
    // refused, and the second operator's request schedules deletion. Nothing is destroyed yet.
    set_legal_hold(&app, &org, HoldLifecycle::Released).await;
    let (status, body) = call(&operator, DELETE, "operator", delete.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["organisation"]["state"], "ORGANISATION_STATE_ACTIVE");
    assert_eq!(body["organisation"]["deletionProposedBy"], "operator-admin");
    let (status, body) = call(&operator, DELETE, "operator", delete.clone()).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
    assert!(body.to_string().contains("GRDR-ORG-0004"), "{body}");
    let (status, body) = call(&operator, DELETE, "operator-2", delete.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["retentionNotice"].as_str().unwrap().contains("#143")
            && body["retentionNotice"].as_str().unwrap().contains("VACUUM"),
        "the operator is told what PostgreSQL heap/VACUUM and backups keep: {body}"
    );
    assert_eq!(body["organisation"]["deletionProposedBy"], "");
    assert_eq!(body["organisation"]["state"], "ORGANISATION_STATE_DELETING");
    assert!(
        !body["organisation"]["shredAfter"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    assert!(dir.join(state_layout::LAKE_KEK_FILE).is_file());

    // `deleting` behaves as suspended: the owner can still read and export, not change.
    assert_eq!(
        call(&console, PEOPLE, "console", json!({})).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&console, EXPORT, "console", json!({})).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&console, MUTATION, "console", json!({})).await.0,
        StatusCode::FORBIDDEN
    );

    // A shred inside the cancel window is refused.
    let early = app
        .operator_plane
        .shred_organisation(&org, Timestamp::now())
        .await
        .unwrap_err();
    assert_eq!(early.reason(), "ORGANISATION_LIFECYCLE_PRECONDITION");
    assert!(dir.join(state_layout::LAKE_KEK_FILE).is_file());

    // Cancel restores the previous state; suspend and resume round-trip.
    let (status, body) = call(
        &operator,
        CANCEL_DELETION,
        "operator",
        json!({"organisationId": org.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["organisation"]["state"], "ORGANISATION_STATE_ACTIVE");
    let (_, body) = call(
        &operator,
        SUSPEND,
        "operator",
        json!({"organisationId": org.as_str()}),
    )
    .await;
    assert_eq!(
        body["organisation"]["state"],
        "ORGANISATION_STATE_SUSPENDED"
    );
    let (_, body) = call(
        &operator,
        RESUME,
        "operator",
        json!({"organisationId": org.as_str()}),
    )
    .await;
    assert_eq!(body["organisation"]["state"], "ORGANISATION_STATE_ACTIVE");

    // Past the window the sweep shreds: key first, then rows in every file, blobs and keys.
    for approver in ["operator-2", "operator"] {
        let (status, _) = call(&operator, DELETE, approver, delete.clone()).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(
        app.organisation_directory.get(&org).unwrap().unwrap().state,
        OrganisationState::Deleting
    );
    let window = i64::from(app.limits.server.tenancy.deletion_cancel_window_days);
    let later = Timestamp::now()
        .checked_add(SignedDuration::from_secs((window + 1) * 86_400))
        .unwrap();
    let shredded = app.operator_plane.sweep_deletions(later).await.unwrap();
    assert_eq!(shredded, vec![org.clone()]);
    assert!(
        !dir.join(state_layout::LAKE_KEK_FILE).exists(),
        "KEK must be shredded"
    );
    assert!(
        dir.join("lake.kek.destroyed").is_file(),
        "tombstone blocks key regeneration"
    );
    assert!(!dir.join(state_layout::SIGNING_KEY_FILE).exists());
    assert!(!dir.join(state_layout::RESPOND_FILE).exists());
    assert!(!tenant_blobs.exists(), "tenant blobs must be purged");
    assert_eq!(
        organisation_rows(&dir, &org),
        0,
        "no organisation row may remain in any file"
    );

    let (_, fetched) = call(
        &operator,
        GET,
        "operator",
        json!({"organisationId": org.as_str()}),
    )
    .await;
    assert_eq!(
        fetched["organisation"]["state"],
        "ORGANISATION_STATE_DELETED"
    );
    let audit = app.operator_plane.operator_audit_entries().unwrap();
    for kind in [
        "operator.organisation.deletion_requested",
        "operator.organisation.deletion_cancelled",
        "operator.organisation.shred_started",
        "operator.organisation.deleted",
    ] {
        assert!(
            audit
                .iter()
                .any(|entry| entry.kind == kind && entry.actor == "operator-admin"),
            "missing {kind}"
        );
    }
    let seq_of = |kind: &str| audit.iter().find(|e| e.kind == kind).map(|e| e.seq);
    let started = seq_of("operator.organisation.shred_started");
    let deleted = seq_of("operator.organisation.deleted");
    assert!(started < deleted, "the intent is written before the shred");

    for path in [PEOPLE, FINDINGS, EXPORT, MUTATION] {
        assert_eq!(
            call(&console, path, "console", json!({})).await.0,
            StatusCode::FORBIDDEN,
            "deleted org must reject {path}"
        );
    }
    let ingest = endpoint.request(
        DEVICE_INGEST,
        &json!({"deviceId": endpoint.id, "receipts": []}),
        None,
    );
    let (status, body) = crate::device_auth_tests::post(&console, ingest).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // The server starts again on the shredded install with only the Operator Plane serving it,
    // and recreates no key or tenant file.
    drop(console);
    drop(operator);
    drop(app);
    let restarted = open_disk(&dir);
    assert_eq!(restarted.org_id(), &org);
    assert!(restarted.storage.is_none());
    assert!(!dir.join(state_layout::LAKE_KEK_FILE).exists());
    assert!(!dir.join(state_layout::SIGNING_KEY_FILE).exists());
    let security = ServerSecurityConfig {
        api_token: Some("console".into()),
        operator_token: Some("operator".into()),
        ..Default::default()
    };
    let operator = crate::routes::build_operator_router_with_security(
        restarted.clone(),
        None,
        security.clone(),
    );
    let console =
        crate::routes::build_console_router_with_security(restarted.clone(), None, security);
    let (status, fetched) = call(
        &operator,
        GET,
        "operator",
        json!({"organisationId": org.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        fetched["organisation"]["state"],
        "ORGANISATION_STATE_DELETED"
    );
    assert_eq!(
        call(&console, PEOPLE, "console", json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    drop(console);
    drop(operator);
    drop(restarted);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_replica_forgets_a_deleted_initial_organisation_once() {
    let dir = std::env::temp_dir().join(format!("grdr-org-forget-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let own = Organisation::new(
        "Forget Co",
        OwnerOfRecord::Customer,
        "operator-admin".into(),
    )
    .unwrap();
    OrganisationDirectory::open_embedded(Some(&dir))
        .unwrap()
        .insert_initial(&own)
        .unwrap();
    let app = open_disk(&dir);
    let org = app.org_id().clone();
    seed_tenant_data(&app, &org).await;
    assert!(organisation_rows(&dir, &org) > 0);

    // Another replica shredded the organisation: the directory says deleted while this
    // replica still holds its local state.
    let past = Timestamp::now()
        .checked_sub(SignedDuration::from_secs(60))
        .unwrap();
    let directory = &app.organisation_directory;
    directory
        .change(
            &org,
            LifecycleChange::RequestDeletion {
                shred_after: past,
                quorum: DeletionQuorum::One,
            },
            "opr",
        )
        .unwrap();
    directory
        .change(
            &org,
            LifecycleChange::Shred {
                now: Timestamp::now(),
            },
            "opr",
        )
        .unwrap();
    app.operator_plane
        .sweep_deletions(Timestamp::now())
        .await
        .unwrap();
    assert_eq!(organisation_rows(&dir, &org), 0);
    assert!(!dir.join(state_layout::LAKE_KEK_FILE).exists());
    assert!(!dir.join(state_layout::SIGNING_KEY_FILE).exists());
    assert!(dir.join(state_layout::ORGANISATION_DELETED_FILE).is_file());

    // Done once: later sweeps leave this replica's state directory alone.
    std::fs::write(dir.join(state_layout::SIGNING_KEY_FILE), b"left alone").unwrap();
    app.operator_plane
        .sweep_deletions(Timestamp::now())
        .await
        .unwrap();
    assert!(dir.join(state_layout::SIGNING_KEY_FILE).is_file());
    drop(app);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mirrored_ha_lake_holds_block_shred_and_unreported_expired_holder_is_refused() {
    use std::collections::BTreeSet;
    use std::sync::atomic::Ordering;

    use grdr_jobs::SqliteJobJournal;
    use grdr_ports::{
        JobPort as _, KvSnapshotRepo as _, LeaseAcquireOutcome, LegalHoldRequest, LegalHoldScope,
        RetentionClass,
    };
    use grdr_rel_sqlite::SqliteRelationalStore;

    let dir = std::env::temp_dir().join(format!("grdr-ha-holds-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let app = open_disk(&dir);
    let org = app.org_id().clone();
    let storage = app.storage.as_ref().unwrap();
    let shared_kv = SqliteRelationalStore::open_in_memory().unwrap();
    let shared_jobs = SqliteJobJournal::open(&dir.join("shared-jobs.sqlite3")).unwrap();
    let lease_name = state_layout::event_store_lease(org.as_str());
    let now_ms = Timestamp::now().as_millisecond();

    let hold = storage
        .place_lake_hold(
            &org,
            &LegalHoldRequest {
                hold_id: "lh-ha-remote".into(),
                scope: LegalHoldScope {
                    tables: vec![RetentionClass::Activity],
                    day_start: None,
                    day_end: None,
                    device_ids: Vec::new(),
                    root_session_ids: Vec::new(),
                },
                reason: "litigation".into(),
                incident_ref: None,
                created_by: "legal".into(),
                created_at_ms: now_ms,
                expires_at_ms: None,
            },
        )
        .unwrap();
    assert_eq!(hold.hold_id, "lh-ha-remote");

    let local_report_json = storage
        .kv_get(
            super::persistence::lake_ops::LAKE_HOLDS_MIRROR_NS,
            storage.writer_holder(),
        )
        .unwrap()
        .expect("lake hold report must mirror when placing hold");
    let ctx = SingleCtx::new(org.clone());
    shared_kv
        .put_kv(
            &ctx,
            super::persistence::lake_ops::LAKE_HOLDS_MIRROR_NS,
            "other-replica",
            &local_report_json,
        )
        .unwrap();

    // Another replica that has no local holds sees the mirrored hold.
    let mut remote_seen = BTreeSet::new();
    super::persistence::lake_ops::collect_ha_lake_holds_from_ports(
        &shared_kv,
        &shared_jobs,
        &lease_name,
        &org,
        None,
        now_ms,
        &mut remote_seen,
    )
    .unwrap();
    let scoped_hold = format!("{}:{}:lh-ha-remote", org.as_str().len(), org.as_str());
    assert!(remote_seen.contains(&scoped_hold));

    // Once released on the original holder and mirrored cleanly, another replica sees zero holds.
    storage
        .release_lake_hold(&org, "lh-ha-remote", now_ms + 1)
        .unwrap();
    let cleared_json = storage
        .kv_get(
            super::persistence::lake_ops::LAKE_HOLDS_MIRROR_NS,
            storage.writer_holder(),
        )
        .unwrap()
        .unwrap();
    shared_kv
        .put_kv(
            &ctx,
            super::persistence::lake_ops::LAKE_HOLDS_MIRROR_NS,
            "other-replica",
            &cleared_json,
        )
        .unwrap();
    let mut after_release = BTreeSet::new();
    super::persistence::lake_ops::collect_ha_lake_holds_from_ports(
        &shared_kv,
        &shared_jobs,
        &lease_name,
        &org,
        None,
        now_ms + 2,
        &mut after_release,
    )
    .unwrap();
    assert!(after_release.is_empty());

    // An expired holder whose latest fence has no mirrored report must refuse the shred.
    let LeaseAcquireOutcome::Acquired(record) = shared_jobs
        .acquire_lease(&lease_name, "unreported-holder", now_ms, 50)
        .unwrap()
    else {
        panic!("expected lease acquire");
    };
    assert!(matches!(record.state, grdr_ports::LeaseState::Held { .. }));

    // Also prove Finding 4: served_elsewhere checks lease expiry using directory.now() clock offset.
    app.organisation_directory
        .clock_offset_ms
        .store(0, Ordering::SeqCst);
    assert!(
        super::persistence::lake_ops::served_elsewhere_via(
            &app.organisation_directory,
            &shared_jobs,
            &lease_name,
            false,
        )
        .unwrap(),
        "before expiry on DB clock the lease is held"
    );
    app.organisation_directory
        .clock_offset_ms
        .store(60_000, Ordering::SeqCst);
    assert!(
        !super::persistence::lake_ops::served_elsewhere_via(
            &app.organisation_directory,
            &shared_jobs,
            &lease_name,
            false,
        )
        .unwrap(),
        "with DB clock past expiry served_elsewhere follows directory.now()"
    );

    let mut expired_check = BTreeSet::new();
    let err = super::persistence::lake_ops::collect_ha_lake_holds_from_ports(
        &shared_kv,
        &shared_jobs,
        &lease_name,
        &org,
        None,
        now_ms + 60_000,
        &mut expired_check,
    )
    .unwrap_err();
    assert_eq!(err.code, super::organisation::CODE_ORGANISATION_HELD);

    drop(app);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn embedded_install_can_host_a_new_organisation_after_tombstone() {
    use grdr_proto::api::operator_organisation::CREATE;

    let dir = std::env::temp_dir().join(format!("grdr-emb-recreate-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let initial_org = Organisation::new(
        "Initial Embedded Co",
        OwnerOfRecord::Customer,
        "operator-admin".into(),
    )
    .unwrap();
    OrganisationDirectory::open_embedded(Some(&dir))
        .unwrap()
        .insert_initial(&initial_org)
        .unwrap();
    let app = open_disk(&dir);
    let old_org_id = app.org_id().clone();
    seed_tenant_data(&app, &old_org_id).await;

    let security = with_second_operator(ServerSecurityConfig {
        api_token: Some("console".into()),
        operator_token: Some("operator".into()),
        ..Default::default()
    });
    let operator =
        crate::routes::build_operator_router_with_security(app.clone(), None, security.clone());

    // Refuse creating a second embedded organisation while an active one exists.
    assert_eq!(
        call(&operator, CREATE, "operator", json!({"name": "Blocked"}))
            .await
            .0,
        StatusCode::PRECONDITION_FAILED
    );

    // Shred the sole organisation.
    let delete_req = json!({
        "organisationId": old_org_id.as_str(),
        "confirmation": old_org_id.as_str()
    });
    assert_eq!(
        call(&operator, DELETE, "operator", delete_req.clone())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&operator, DELETE, "operator-2", delete_req).await.0,
        StatusCode::OK
    );
    let future = Timestamp::now()
        .checked_add(SignedDuration::from_secs(
            (i64::from(app.limits.server.tenancy.deletion_cancel_window_days) + 1) * 86_400,
        ))
        .unwrap();
    app.operator_plane.sweep_deletions(future).await.unwrap();
    assert!(dir.join(state_layout::ORGANISATION_DELETED_FILE).is_file());

    // Normal restart preserves the Deleted tombstone until the operator creates a replacement.
    drop(operator);
    drop(app);
    let tombstone_boot = open_disk(&dir);
    assert_eq!(tombstone_boot.org_id(), &old_org_id);
    assert!(tombstone_boot.storage.is_none());

    let operator =
        crate::routes::build_operator_router_with_security(tombstone_boot.clone(), None, security);
    let (status, created) = call(
        &operator,
        CREATE,
        "operator",
        json!({"name": "Replacement Co", "requestId": "req-emb-replace-1"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let new_org_id =
        OrgId::new(created["organisation"]["organisationId"].as_str().unwrap()).unwrap();
    assert_ne!(new_org_id, old_org_id);
    assert!(
        !dir.join(state_layout::ORGANISATION_DELETED_FILE).exists(),
        "creating a replacement organisation clears the deleted marker"
    );

    // Next start boots the replacement organisation with live storage while keeping old history.
    drop(operator);
    drop(tombstone_boot);
    let reborn = open_disk(&dir);
    assert_eq!(reborn.org_id(), &new_org_id);
    assert!(reborn.storage.is_some());
    assert_eq!(
        reborn
            .organisation_directory
            .get(&old_org_id)
            .unwrap()
            .unwrap()
            .state,
        OrganisationState::Deleted
    );
    drop(reborn);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn embedded_disk_recreated_organisation_is_not_wiped_and_serves_before_restart() {
    use grdr_proto::api::operator_organisation::CREATE;

    let dir = std::env::temp_dir().join(format!("grdr-emb-sweep-safe-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let initial_org = Organisation::new(
        "Initial Co",
        OwnerOfRecord::Customer,
        "operator-admin".into(),
    )
    .unwrap();
    OrganisationDirectory::open_embedded(Some(&dir))
        .unwrap()
        .insert_initial(&initial_org)
        .unwrap();
    let app = open_disk(&dir);
    let old_org_id = app.org_id().clone();
    seed_tenant_data(&app, &old_org_id).await;

    let security = with_second_operator(ServerSecurityConfig {
        api_token: Some("console".into()),
        operator_token: Some("operator".into()),
        ..Default::default()
    });
    let operator =
        crate::routes::build_operator_router_with_security(app.clone(), None, security.clone());
    let console = crate::routes::build_tenant_listener(
        app.clone(),
        None,
        security.clone(),
        crate::federation::FederationState::from_app(app.clone()),
    );

    let delete_req = json!({
        "organisationId": old_org_id.as_str(),
        "confirmation": old_org_id.as_str()
    });
    assert_eq!(
        call(&operator, DELETE, "operator", delete_req.clone())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&operator, DELETE, "operator-2", delete_req).await.0,
        StatusCode::OK
    );
    let future = Timestamp::now()
        .checked_add(SignedDuration::from_secs(
            (i64::from(app.limits.server.tenancy.deletion_cancel_window_days) + 1) * 86_400,
        ))
        .unwrap();
    assert_eq!(
        app.operator_plane.sweep_deletions(future).await.unwrap(),
        vec![old_org_id.clone()]
    );
    assert!(dir.join(state_layout::ORGANISATION_DELETED_FILE).is_file());

    // Recreate org_B WITHOUT restarting the process.
    let (status, created) = call(
        &operator,
        CREATE,
        "operator",
        json!({"name": "Replacement Live Co", "requestId": "req-emb-live-replace"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let new_org_id =
        OrgId::new(created["organisation"]["organisationId"].as_str().unwrap()).unwrap();
    assert_ne!(new_org_id, old_org_id);
    assert!(!dir.join(state_layout::ORGANISATION_DELETED_FILE).exists());

    // Subsequent sweeps BEFORE restart must not re-purge old_org_id or wipe dir, and console
    // immediately reloads and serves new_org_id without server restart.
    app.operator_plane.sweep_deletions(future).await.unwrap();
    assert!(!dir.join(state_layout::ORGANISATION_DELETED_FILE).exists());
    let (console_status, users) = call(&console, PEOPLE, "console", json!({})).await;
    assert_eq!(console_status, StatusCode::OK, "{users}");
    assert!(dir.join(state_layout::LAKE_KEK_FILE).is_file());

    // After restart (primary_org == new_org_id), sweeping deletions must still keep dir and org_B
    // intact rather than calling fs::remove_dir_all(&dir) on the old tombstone.
    drop(console);
    drop(operator);
    drop(app);
    for _ in 0..50 {
        if !grdr_server_config::dir_lock::dir_in_use(&dir).unwrap() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let reborn = open_disk(&dir);
    assert_eq!(reborn.org_id(), &new_org_id);
    assert!(reborn.storage.is_some());
    reborn.operator_plane.sweep_deletions(future).await.unwrap();
    assert!(dir.is_dir());
    assert!(dir.join(state_layout::ORGANISATION_FILE).is_file());
    assert!(dir.join(state_layout::LAKE_KEK_FILE).is_file());
    assert!(!dir.join(state_layout::ORGANISATION_DELETED_FILE).exists());
    assert_eq!(
        reborn
            .organisation_directory
            .get(&new_org_id)
            .unwrap()
            .unwrap()
            .state,
        OrganisationState::Active
    );
    assert_eq!(
        reborn
            .organisation_directory
            .get(&old_org_id)
            .unwrap()
            .unwrap()
            .state,
        OrganisationState::Deleted
    );
    drop(reborn);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn concurrent_disk_primary_replacement_serializes_cleanup_and_sync() {
    use grdr_proto::api::operator_organisation::CREATE;

    let dir = std::env::temp_dir().join(format!("grdr-emb-conc-replace-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let initial_org = Organisation::new(
        "Initial Conc Co",
        OwnerOfRecord::Customer,
        "operator-admin".into(),
    )
    .unwrap();
    OrganisationDirectory::open_embedded(Some(&dir))
        .unwrap()
        .insert_initial(&initial_org)
        .unwrap();
    let app = open_disk(&dir);
    let old_org_id = app.org_id().clone();
    seed_tenant_data(&app, &old_org_id).await;

    let security = with_second_operator(ServerSecurityConfig {
        api_token: Some("console".into()),
        operator_token: Some("operator".into()),
        ..Default::default()
    });
    let operator =
        crate::routes::build_operator_router_with_security(app.clone(), None, security.clone());
    let console = crate::routes::build_tenant_listener(
        app.clone(),
        None,
        security,
        crate::federation::FederationState::from_app(app.clone()),
    );

    let delete_req = json!({
        "organisationId": old_org_id.as_str(),
        "confirmation": old_org_id.as_str()
    });
    assert_eq!(
        call(&operator, DELETE, "operator", delete_req.clone())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&operator, DELETE, "operator-2", delete_req).await.0,
        StatusCode::OK
    );
    let future = Timestamp::now()
        .checked_add(SignedDuration::from_secs(
            (i64::from(app.limits.server.tenancy.deletion_cancel_window_days) + 1) * 86_400,
        ))
        .unwrap();
    assert_eq!(
        app.operator_plane.sweep_deletions(future).await.unwrap(),
        vec![old_org_id.clone()]
    );
    assert!(dir.join(state_layout::ORGANISATION_DELETED_FILE).is_file());

    // Race two distinct replacement creates alongside concurrent console reads triggering
    // `sync_disk_primary`: only one create may win and pre-publish cleanup completes first.
    let (r1, r2, c1, c2) = tokio::join!(
        call(
            &operator,
            CREATE,
            "operator",
            json!({"name": "Concurrent Replace A", "requestId": "req-conc-a"}),
        ),
        call(
            &operator,
            CREATE,
            "operator",
            json!({"name": "Concurrent Replace B", "requestId": "req-conc-b"}),
        ),
        call(&console, PEOPLE, "console", json!({})),
        call(&console, PEOPLE, "console", json!({})),
    );
    let create_statuses = [r1.0, r2.0];
    assert_eq!(
        create_statuses
            .iter()
            .filter(|&&s| s == StatusCode::OK)
            .count(),
        1,
        "exactly one concurrent replacement create must win: ({:?}, {:?})",
        r1,
        r2
    );
    assert_eq!(
        create_statuses
            .iter()
            .filter(|&&s| s == StatusCode::PRECONDITION_FAILED)
            .count(),
        1,
        "second concurrent create must fail precondition: ({:?}, {:?})",
        r1,
        r2
    );
    assert!(matches!(c1.0, StatusCode::OK | StatusCode::FORBIDDEN));
    assert!(matches!(c2.0, StatusCode::OK | StatusCode::FORBIDDEN));
    assert!(!dir.join(state_layout::ORGANISATION_DELETED_FILE).exists());

    let (post_status, people) = call(&console, PEOPLE, "console", json!({})).await;
    assert_eq!(post_status, StatusCode::OK, "{people}");
    assert!(
        !people.to_string().contains("usr_old"),
        "replacement primary must not inherit purged old-org rows: {people}"
    );
    assert!(dir.join(state_layout::LAKE_KEK_FILE).is_file());

    drop(console);
    drop(operator);
    drop(app);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn failed_embedded_disk_create_preserves_deletion_tombstones() {
    use grdr_ports::operator_namespaces::OPERATOR_AUDIT;
    use grdr_proto::api::operator_organisation::CREATE;

    let dir =
        std::env::temp_dir().join(format!("grdr-emb-fail-tombstone-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let initial_org = Organisation::new(
        "Doomed Co",
        OwnerOfRecord::Customer,
        "operator-admin".into(),
    )
    .unwrap();
    OrganisationDirectory::open_embedded(Some(&dir))
        .unwrap()
        .insert_initial(&initial_org)
        .unwrap();
    let app = open_disk(&dir);
    let old_org_id = app.org_id().clone();
    seed_tenant_data(&app, &old_org_id).await;

    let security = with_second_operator(ServerSecurityConfig {
        api_token: Some("console".into()),
        operator_token: Some("operator".into()),
        ..Default::default()
    });
    let operator = crate::routes::build_operator_router_with_security(app.clone(), None, security);

    let delete_req = json!({
        "organisationId": old_org_id.as_str(),
        "confirmation": old_org_id.as_str()
    });
    assert_eq!(
        call(&operator, DELETE, "operator", delete_req.clone())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&operator, DELETE, "operator-2", delete_req).await.0,
        StatusCode::OK
    );
    let future = Timestamp::now()
        .checked_add(SignedDuration::from_secs(
            (i64::from(app.limits.server.tenancy.deletion_cancel_window_days) + 1) * 86_400,
        ))
        .unwrap();
    assert_eq!(
        app.operator_plane.sweep_deletions(future).await.unwrap(),
        vec![old_org_id.clone()]
    );
    assert!(dir.join(state_layout::ORGANISATION_DELETED_FILE).is_file());
    assert!(dir.join("lake.kek.destroyed").is_file());

    // Simulate a commit/audit failure inside CreateOrganisation: deletion tombstones must remain
    // untouched so no half-initialized primary can silently replace the purged tenant.
    app.operator_plane.kv.fail_writes_in(Some(OPERATOR_AUDIT));
    let (fail_status, fail_body) = call(
        &operator,
        CREATE,
        "operator",
        json!({"name": "Aborted Replacement", "requestId": "req-aborted-create"}),
    )
    .await;
    assert_ne!(
        fail_status,
        StatusCode::OK,
        "failed audit write must fail CreateOrganisation: {fail_body}"
    );
    assert!(dir.join(state_layout::ORGANISATION_DELETED_FILE).is_file());
    assert!(dir.join("lake.kek.destroyed").is_file());
    assert!(
        !app.organisation_directory
            .has_live_embedded_organisation()
            .unwrap()
    );
    let recs = app.organisation_directory.list().unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].id, old_org_id);
    assert_eq!(recs[0].state, OrganisationState::Deleted);

    app.operator_plane.kv.fail_writes_in(None);
    let (ok_status, ok_body) = call(
        &operator,
        CREATE,
        "operator",
        json!({"name": "Recovered Replacement", "requestId": "req-recovered-create"}),
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK, "{ok_body}");
    assert!(!dir.join(state_layout::ORGANISATION_DELETED_FILE).exists());
    assert!(!dir.join("lake.kek.destroyed").exists());

    drop(operator);
    drop(app);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn embedded_disk_replacement_updates_operator_routes_background_tasks_and_federation_prune() {
    use grdr_crypto::SigningKeypair;
    use grdr_model::SigningKeypairExt as _;
    use grdr_proto::api::operator_organisation::CREATE;
    use std::sync::Arc;

    use crate::bff::browser_support_tests::BrowserPerson;
    use crate::bff::{Account, Bff, OPERATOR_TENANT};

    let dir = std::env::temp_dir().join(format!("grdr-emb-op-replace-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let initial_org = Organisation::new(
        "Retiring Co",
        OwnerOfRecord::Customer,
        "operator-admin".into(),
    )
    .unwrap();
    OrganisationDirectory::open_embedded(Some(&dir))
        .unwrap()
        .insert_initial(&initial_org)
        .unwrap();
    let app = open_disk(&dir);
    let old_org_id = app.org_id().clone();
    seed_tenant_data(&app, &old_org_id).await;

    let operator_host = "operator.example.test";
    let operator_bff = Arc::new(
        Bff::new(
            app.clone(),
            AuthPlane::Operator,
            format!("https://{operator_host}").parse().unwrap(),
        )
        .unwrap(),
    );
    let mut security = with_second_operator(ServerSecurityConfig {
        api_token: Some("console".into()),
        operator_token: Some("operator".into()),
        bff: Some(operator_bff.clone()),
        ..Default::default()
    });
    security.principal_tokens.insert(
        "op-step-up".into(),
        PrincipalIdentity {
            tenant_id: OPERATOR_TENANT.into(),
            principal_id: "opr_step_up".into(),
            plane: AuthPlane::Operator,
            kind: crate::auth::PrincipalKind::Person,
            roles: vec!["platform-operator".into(), "gitops-operator".into()],
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );

    let ca = crate::tls_tests::issuer("disk replace tls CA");
    let old_leaf = crate::tls_tests::leaf(
        &ca,
        crate::tls_tests::HOST,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    );
    let new_leaf = crate::tls_tests::leaf(
        &ca,
        crate::tls_tests::HOST,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    );
    let old_key = crate::tls_rotation::CertificateKey::of_leaf(old_leaf.0.der()).unwrap();
    let new_key = crate::tls_rotation::CertificateKey::of_leaf(new_leaf.0.der()).unwrap();
    let new_pin = new_key.pin.clone();
    app.tls_rotation.choose(
        &old_key,
        Some(&new_key),
        Timestamp::now().as_second().saturating_add(86_400),
    );

    let startup_fed = crate::federation::FederationState::from_app(app.clone());
    startup_fed.start_prune_worker();
    assert!(startup_fed.is_prune_worker_active());

    let operator =
        crate::routes::build_operator_router_with_security(app.clone(), None, security.clone());
    let mut console_security = security;
    console_security.bff = None;
    let (listener, console) = crate::routes::build_tenant_listener_for_test(
        app.clone(),
        None,
        console_security,
        startup_fed.clone(),
    );

    let delete_req = json!({
        "organisationId": old_org_id.as_str(),
        "confirmation": old_org_id.as_str()
    });
    assert_eq!(
        call(&operator, DELETE, "operator", delete_req.clone())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&operator, DELETE, "operator-2", delete_req).await.0,
        StatusCode::OK
    );
    let future = Timestamp::now()
        .checked_add(SignedDuration::from_secs(
            (i64::from(app.limits.server.tenancy.deletion_cancel_window_days) + 1) * 86_400,
        ))
        .unwrap();
    assert_eq!(
        app.operator_plane.sweep_deletions(future).await.unwrap(),
        vec![old_org_id.clone()]
    );

    let (st_create, created) = call(
        &operator,
        CREATE,
        "operator",
        json!({"name": "Replacement Co", "requestId": "req-live-replace"}),
    )
    .await;
    assert_eq!(st_create, StatusCode::OK, "{created}");
    let new_org_id = created["organisation"]["organisationId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(new_org_id, old_org_id.as_str());

    // Console request triggers TenantListener sync_disk_primary, stopping the old prune worker
    // and starting the replacement FederationState prune worker.
    let (st_people, people) = call(&console, PEOPLE, "console", json!({})).await;
    assert_eq!(st_people, StatusCode::OK, "{people}");
    assert!(!startup_fed.is_prune_worker_active());
    assert!(listener.active_federation_prune_active().await);

    // Operator certificate rotation routes must read/write against the replacement AppState.
    let (st_rot, rot_body) = call(
        &operator,
        "/grdr.operator.v1alpha1.OperatorService/GetServerCertificateRotation",
        "op-step-up",
        json!({}),
    )
    .await;
    assert_eq!(st_rot, StatusCode::OK, "{rot_body}");
    assert_eq!(rot_body["rotation"]["nextPin"], new_pin);

    let (st_approve, approve_body) = call(
        &operator,
        "/grdr.operator.v1alpha1.OperatorService/ApproveServerCertificateSwitch",
        "op-step-up",
        json!({"nextPin": new_pin}),
    )
    .await;
    assert_eq!(st_approve, StatusCode::OK, "{approve_body}");

    let op_alice = BrowserPerson::sign_in(
        &operator,
        &operator_bff,
        operator_host,
        Account {
            id: "opr_alice".into(),
            tenant: OPERATOR_TENANT.into(),
            roles: vec!["platform-operator".into(), "support-staff".into()],
        },
    )
    .await;
    let op_dave = BrowserPerson::sign_in(
        &operator,
        &operator_bff,
        operator_host,
        Account {
            id: "opr_dave".into(),
            tenant: OPERATOR_TENANT.into(),
            roles: vec!["security-oncall".into()],
        },
    )
    .await;

    // Retired organisation must return NotFound for RequestSupportAccess; replacement succeeds.
    let (st_old_sup, old_sup_body) = op_alice
        .post(
            &operator,
            "/grdr.operator.v1alpha1.OperatorService/RequestSupportAccess",
            &json!({
                "orgId": old_org_id.as_str(),
                "kind": "break_glass",
                "ticketRef": "INC-RETIRED",
                "reason": "retired primary should not be served",
            }),
            false,
        )
        .await;
    assert_eq!(st_old_sup, StatusCode::NOT_FOUND, "{old_sup_body}");

    let (st_new_sup, new_sup_body) = op_alice
        .post(
            &operator,
            "/grdr.operator.v1alpha1.OperatorService/RequestSupportAccess",
            &json!({
                "orgId": new_org_id,
                "kind": "break_glass",
                "ticketRef": "INC-LIVE-1",
                "reason": "post-replacement support access",
            }),
            false,
        )
        .await;
    assert_eq!(st_new_sup, StatusCode::OK, "{new_sup_body}");
    let grant_id = new_sup_body["grant"]["grantId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(new_sup_body["grant"]["orgId"], new_org_id);

    let (st_open, open_body) = op_dave
        .post(
            &operator,
            "/grdr.operator.v1alpha1.OperatorService/ApproveBreakGlass",
            &json!({"grantId": grant_id}),
            true,
        )
        .await;
    assert_eq!(st_open, StatusCode::OK, "{open_body}");

    let (st_ov, ov_body) = op_alice
        .post(
            &operator,
            "/grdr.operator.v1alpha1.OperatorService/GetOrganisationOverview",
            &json!({"grantId": grant_id}),
            false,
        )
        .await;
    assert_eq!(st_ov, StatusCode::OK, "{ov_body}");

    let (st_aud, aud_body) = op_alice
        .post(
            &operator,
            "/grdr.operator.v1alpha1.OperatorService/ListOrganisationAuditEvents",
            &json!({"grantId": grant_id}),
            false,
        )
        .await;
    assert_eq!(st_aud, StatusCode::OK, "{aud_body}");
    assert!(
        aud_body["entries"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty()),
        "replacement organisation audit must hold support records: {aud_body}"
    );

    // Operator REST GitOps routes must resolve the live replacement primary.
    let get_req = Request::get("/v1/operator/gitops-binding")
        .header("authorization", "Bearer op-step-up")
        .body(Body::empty())
        .unwrap();
    let get_resp = operator.clone().oneshot(get_req).await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);

    let signer = SigningKeypair::generate().unwrap().public_info();
    let put_body = json!({
        "source": "git",
        "repoUrl": "https://git.example/replacement-policy",
        "branch": "main",
        "path": "packs/",
        "commit": "deadbeef",
        "signers": [signer],
    })
    .to_string()
    .into_bytes();
    let put_src = crate::confirm::test_support::pair_headers(&[
        ("authorization", "Bearer op-step-up"),
        ("content-type", "application/json"),
    ]);
    let put_confirm = crate::confirm::test_support::preview_confirm_headers(
        &operator,
        axum::http::Method::PUT,
        "/v1/gitops-binding",
        &put_src,
        &put_body,
    )
    .await;
    let mut put_builder = Request::put("/v1/gitops-binding")
        .header("authorization", "Bearer op-step-up")
        .header("content-type", "application/json")
        .header("idempotency-key", "idem-replace-gitops-put");
    for (k, v) in put_confirm {
        put_builder = put_builder.header(k, v);
    }
    let put_req = put_builder.body(Body::from(put_body)).unwrap();
    let put_resp = operator.clone().oneshot(put_req).await.unwrap();
    let put_status = put_resp.status();
    let put_bytes = to_bytes(put_resp.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(
        put_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&put_bytes)
    );

    let get_after = Request::get("/v1/operator/gitops-binding")
        .header("authorization", "Bearer op-step-up")
        .body(Body::empty())
        .unwrap();
    let after_resp = operator.clone().oneshot(get_after).await.unwrap();
    assert_eq!(after_resp.status(), StatusCode::OK);
    let after_bytes = to_bytes(after_resp.into_body(), 1024 * 1024).await.unwrap();
    let after_json: Value = serde_json::from_slice(&after_bytes).unwrap();
    assert_eq!(
        after_json["binding"]["repoUrl"],
        "https://git.example/replacement-policy"
    );

    // Background tasks resolve LiveAppState cleanly onto the replacement primary.
    let live = crate::store::LiveAppState::from_app(&app);
    let resolved = live.resolve().await.unwrap();
    assert_eq!(resolved.org_id().as_str(), new_org_id);
    resolved.refresh_server_certificate_gate().unwrap();
    resolved.prune_support_retention().await;

    drop(console);
    drop(operator);
    drop(listener);
    drop(startup_fed);
    drop(resolved);
    drop(live);
    drop(app);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn replacement_disk_primary_preserves_role_bindings_across_bff_mcp_authzen_and_roles() {
    use std::sync::Arc;

    use futures_util::StreamExt as _;

    use crate::access::{Binding, BindingSource};
    use crate::auth::PrincipalKind;
    use crate::bff::browser_support_tests::{browser, send};
    use crate::bff::{Account, Bff, OPERATOR_TENANT, SignIn};
    use grdr_proto::api::operator_organisation::CREATE;

    let dir = std::env::temp_dir().join(format!(
        "grdr-emb-replace-bindings-{}",
        uuid::Uuid::now_v7()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let initial_org = Organisation::new(
        "Retiring Bindings Co",
        OwnerOfRecord::Customer,
        "operator-admin".into(),
    )
    .unwrap();
    OrganisationDirectory::open_embedded(Some(&dir))
        .unwrap()
        .insert_initial(&initial_org)
        .unwrap();
    let app = open_disk(&dir);
    let old_org_id = app.org_id().clone();

    app.role_bindings
        .bind(
            BindingSource::PrincipalsFile,
            old_org_id.as_str(),
            "acc_old_owner",
            Binding {
                kind: PrincipalKind::Person,
                roles: vec!["owner".to_owned()],
            },
        )
        .unwrap();
    app.operator_plane
        .role_bindings
        .bind(
            BindingSource::PrincipalsFile,
            OPERATOR_TENANT,
            "opr_disk_test",
            Binding {
                kind: PrincipalKind::Person,
                roles: vec!["platform-operator".to_owned()],
            },
        )
        .unwrap();
    assert!(
        app.role_bindings
            .get(OPERATOR_TENANT, "opr_disk_test")
            .is_none()
    );

    let console_host = "console.example.test";
    let console_origin = format!("https://{console_host}");
    let startup_bff = Arc::new(
        Bff::new(
            app.clone(),
            AuthPlane::Console,
            console_origin.parse().unwrap(),
        )
        .unwrap(),
    );
    let old_cookie_hdr = startup_bff
        .issue(Account {
            id: "acc_old_owner".into(),
            tenant: old_org_id.as_str().to_owned(),
            roles: vec!["owner".into()],
        })
        .unwrap();
    let old_cookie = old_cookie_hdr
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let operator_security = with_second_operator(ServerSecurityConfig {
        api_token: Some("console".into()),
        operator_token: Some("operator".into()),
        ..Default::default()
    });
    let operator =
        crate::routes::build_operator_router_with_security(app.clone(), None, operator_security);

    let delete_req = json!({
        "organisationId": old_org_id.as_str(),
        "confirmation": old_org_id.as_str()
    });
    assert_eq!(
        call(&operator, DELETE, "operator", delete_req.clone())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&operator, DELETE, "operator-2", delete_req).await.0,
        StatusCode::OK
    );
    let future = Timestamp::now()
        .checked_add(SignedDuration::from_secs(
            (i64::from(app.limits.server.tenancy.deletion_cancel_window_days) + 1) * 86_400,
        ))
        .unwrap();
    assert_eq!(
        app.operator_plane.sweep_deletions(future).await.unwrap(),
        vec![old_org_id.clone()]
    );
    let (st_create, created) = call(
        &operator,
        CREATE,
        "operator",
        json!({"name": "Replacement Bindings Co", "requestId": "req-live-replace-bindings"}),
    )
    .await;
    assert_eq!(st_create, StatusCode::OK, "{created}");
    let new_org_id = OrgId::new(
        created["organisation"]["organisationId"]
            .as_str()
            .unwrap()
            .to_owned(),
    )
    .unwrap();

    for (id, kind, roles) in [
        (
            "acc_new_owner",
            PrincipalKind::Person,
            vec!["owner".to_owned()],
        ),
        (
            "svc_new_gw",
            PrincipalKind::ServiceAccount,
            vec!["gateway".to_owned()],
        ),
        (
            "acc_new_sponsor",
            PrincipalKind::Person,
            vec!["auditor".to_owned(), "policy-contributor".to_owned()],
        ),
    ] {
        app.role_bindings
            .bind(
                BindingSource::PrincipalsFile,
                new_org_id.as_str(),
                id,
                Binding { kind, roles },
            )
            .unwrap();
    }

    let mut console_security = ServerSecurityConfig {
        api_token: Some("console".into()),
        bff: Some(startup_bff),
        allowed_origins: grdr_server_config::parse_allowed_origins(
            "test",
            std::slice::from_ref(&console_origin),
        )
        .unwrap(),
        ..Default::default()
    };
    console_security.principal_tokens.insert(
        "tok-new-gw".into(),
        PrincipalIdentity {
            principal_id: "svc_new_gw".into(),
            tenant_id: new_org_id.as_str().to_owned(),
            plane: AuthPlane::Console,
            kind: PrincipalKind::ServiceAccount,
            roles: vec!["gateway".to_owned()],
            assurance: ConfirmAssertion::None,
        },
    );
    let startup_fed = crate::federation::FederationState::from_app(app.clone());
    let (listener, console) = crate::routes::build_tenant_listener_for_test(
        app.clone(),
        None,
        console_security,
        startup_fed.clone(),
    );

    // First Console request triggers TenantListener sync_disk_primary onto replacement_org.
    let (st_boot, _) = call(&console, PEOPLE, "console", json!({})).await;
    assert_eq!(st_boot, StatusCode::OK);

    let (active_app, active_bff, active_fed) = listener.active_runtime_for_test().await;
    assert_eq!(active_app.org_id(), &new_org_id);
    assert!(Arc::ptr_eq(&active_app.role_bindings, &app.role_bindings));
    let active_bff = active_bff.expect("replacement Console BFF");

    let new_cookie_hdr = active_bff
        .issue(Account {
            id: "acc_new_owner".into(),
            tenant: new_org_id.as_str().to_owned(),
            roles: vec!["owner".into()],
        })
        .unwrap();
    let new_cookie = new_cookie_hdr.to_str().unwrap().split(';').next().unwrap();
    let (_, sess_json, _) = send(
        &console,
        browser(
            console_host,
            axum::http::Method::GET,
            "/bff/session",
            new_cookie,
        ),
        String::new(),
    )
    .await;
    let csrf = sess_json["csrf_token"].as_str().unwrap().to_owned();

    let (st_roles, roles_body, _) = send(
        &console,
        browser(
            console_host,
            axum::http::Method::POST,
            "/grdr.api.tenancy.v1alpha1.RoleService/ListRoles",
            new_cookie,
        )
        .header("x-grdr-csrf", &csrf),
        "{}".into(),
    )
    .await;
    assert_eq!(st_roles, StatusCode::OK, "{roles_body}");
    let roles_arr = roles_body["roles"].as_array().unwrap();
    let bound_for = |role_id: &str| -> Vec<String> {
        roles_arr
            .iter()
            .find(|r| r["id"] == role_id)
            .and_then(|r| r["boundPrincipals"].as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    assert_eq!(bound_for("owner"), vec!["acc_new_owner".to_owned()]);
    assert_eq!(bound_for("gateway"), vec!["svc_new_gw".to_owned()]);
    assert_eq!(bound_for("auditor"), vec!["acc_new_sponsor".to_owned()]);
    assert!(!roles_body.to_string().contains("acc_old_owner"));
    assert!(!roles_body.to_string().contains("opr_disk_test"));

    // Retired org's Console BFF cookie is refused on replacement primary.
    let (st_old_cookie, _, _) = send(
        &console,
        browser(
            console_host,
            axum::http::Method::GET,
            "/bff/session",
            &old_cookie,
        ),
        String::new(),
    )
    .await;
    assert_eq!(st_old_cookie, StatusCode::FORBIDDEN);

    // /bff/live SSE stream resolves roles from replacement Console BFF.
    let live_resp = console
        .clone()
        .oneshot(
            browser(
                console_host,
                axum::http::Method::GET,
                "/bff/live",
                new_cookie,
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(live_resp.status(), StatusCode::OK);
    active_app.emit_live(
        new_org_id.as_str(),
        crate::access::perm::FINDING_READ,
        "finding.updated",
        "SSE delivered after disk replacement".into(),
        None,
    );
    let mut live_stream = live_resp.into_body().into_data_stream();
    let frame = tokio::time::timeout(std::time::Duration::from_secs(2), live_stream.next())
        .await
        .expect("SSE yields event on replacement primary")
        .unwrap()
        .unwrap();
    let frame_text = String::from_utf8_lossy(&frame);
    assert!(frame_text.contains("SSE delivered"), "{frame_text}");

    // /mcp OAuth resolves sponsor roles on replacement Disk primary.
    let mcp_aud = format!("{console_origin}/mcp");
    let sponsor_tok = active_fed
        .mint_test_token_for_sponsor(
            new_org_id.as_str(),
            "agent_new",
            "acc_new_sponsor",
            "mcp:read mcp:propose mcp:api-read overview.read",
            &mcp_aud,
            300,
        )
        .await;
    let mcp_call = |token: &str, method: &str, params: Value| {
        let console = console.clone();
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        })
        .to_string();
        let auth_val = format!("Bearer {token}");
        async move {
            let resp = console
                .oneshot(
                    Request::post("/mcp")
                        .header("authorization", auth_val)
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let raw = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let val: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            (status, val)
        }
    };
    let (st_list, listed) = mcp_call(&sponsor_tok, "tools/list", json!({})).await;
    assert_eq!(st_list, StatusCode::OK, "{listed}");
    assert!(listed.to_string().contains("search_findings"), "{listed}");
    let (st_ov, ov_res) = mcp_call(
        &sponsor_tok,
        "tools/call",
        json!({
            "name": "call_read_method",
            "arguments": { "method": "/grdr.api.overview.v1alpha1.OverviewService/GetOverview" }
        }),
    )
    .await;
    assert_eq!(st_ov, StatusCode::OK, "{ov_res}");
    assert!(
        ov_res["result"]["structuredContent"]["totalDevices"].is_number(),
        "{ov_res}"
    );
    let old_sponsor_tok = active_fed
        .mint_test_token_for_sponsor(
            new_org_id.as_str(),
            "agent_old",
            "acc_old_owner",
            "mcp:read mcp:propose mcp:api-read overview.read",
            &mcp_aud,
            300,
        )
        .await;
    let (_, old_listed) = mcp_call(&old_sponsor_tok, "tools/list", json!({})).await;
    assert!(!old_listed.to_string().contains("search_findings"));

    // AuthZEN evaluates replacement org subjects and rejects retired org / Operator realm.
    let eval = |payload: Value| {
        let console = console.clone();
        async move {
            let resp = console
                .oneshot(
                    Request::post("/access/v1/evaluation")
                        .header("authorization", "Bearer tok-new-gw")
                        .header("content-type", "application/json")
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let raw = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            serde_json::from_slice::<Value>(&raw).unwrap()
        }
    };
    let allowed = eval(json!({
        "subject": {"type": "user", "id": "acc_new_owner"},
        "action": {"name": "account.read"},
        "resource": {"type": "Account", "id": "acc_new_owner"}
    }))
    .await;
    assert_eq!(allowed["decision"], true, "expected AuthZEN allow");
    let svc_allowed = eval(json!({
        "subject": {"type": "user", "id": "svc_new_gw"},
        "action": {"name": "verdict.evaluate"},
        "resource": {"type": "Organisation", "id": new_org_id.as_str()}
    }))
    .await;
    assert_eq!(svc_allowed["decision"], true, "expected AuthZEN allow");
    let old_eval = eval(json!({
        "subject": {"type": "user", "id": "acc_old_owner"},
        "action": {"name": "account.read"},
        "resource": {"type": "Account", "id": "acc_old_owner"}
    }))
    .await;
    assert_eq!(old_eval["decision"], false, "expected AuthZEN deny");
    let op_eval = eval(json!({
        "subject": {"type": "user", "id": "opr_disk_test"},
        "action": {"name": "account.read"},
        "resource": {"type": "Account", "id": "opr_disk_test"}
    }))
    .await;
    assert_eq!(op_eval["decision"], false, "expected AuthZEN deny");

    // RoleBindings::bind conflict checks remain enforced on the replacement Disk BFF.
    assert!(matches!(
        active_bff.bind_sign_in(
            &Account {
                id: "svc_new_gw".into(),
                tenant: new_org_id.as_str().to_owned(),
                roles: vec!["owner".into()],
            },
            &SignIn::Oidc("sub-conflict".into()),
        ),
        Err(crate::bff::Error::Forbidden)
    ));

    drop(live_stream);
    drop(console);
    drop(operator);
    drop(listener);
    drop(startup_fed);
    drop(active_fed);
    drop(active_bff);
    drop(active_app);
    drop(app);
    let _ = std::fs::remove_dir_all(&dir);
}
