// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The end of a deletion's cancel window fences the organisation on every replica before the
//! shred purges it, and the operator audit chain records only lifecycle changes that happened.

use std::sync::Arc;

use grdr_ports::OrgId;
use jiff::{SignedDuration, Timestamp};

use super::organisation::{
    DeletionProposal, DeletionQuorum, LifecycleChange, Organisation, OrganisationDirectory,
    OrganisationState, OwnerOfRecord,
};
use super::{AppState, StorageBackend};
use crate::auth::{DEVICE_INGEST, check_device_request_admission};
use crate::connect_error::WireEncoding;

fn open(record: Organisation) -> AppState {
    let directory = OrganisationDirectory::open_embedded(None).unwrap();
    directory.insert_initial(&record).unwrap();
    AppState::open_organisation(StorageBackend::Memory, record, Arc::new(directory), false).unwrap()
}

fn tenant() -> AppState {
    open(Organisation::new("Fence Co", OwnerOfRecord::Customer, "acc_owner".into()).unwrap())
}

fn shifted(seconds: i64) -> Timestamp {
    Timestamp::now()
        .checked_add(SignedDuration::from_secs(seconds))
        .unwrap()
}

fn schedule(app: &AppState, shred_after: Timestamp) {
    app.organisation_directory
        .change(
            app.org_id(),
            LifecycleChange::RequestDeletion {
                shred_after,
                quorum: DeletionQuorum::One,
            },
            "opr_a",
        )
        .unwrap();
}

fn audit_kinds(app: &AppState) -> Vec<String> {
    app.operator_plane
        .operator_audit_entries()
        .unwrap()
        .iter()
        .map(|entry| entry.kind.clone())
        .collect()
}

#[tokio::test]
async fn the_end_of_the_cancel_window_refuses_device_writes_and_cancellation() {
    let app = tenant();
    schedule(&app, shifted(3_600));
    assert!(
        check_device_request_admission(
            &app,
            DEVICE_INGEST,
            false,
            Some((WireEncoding::Json, br#"{"deviceId":"dev","receipts":[]}"#)),
        )
        .is_ok(),
        "deleting behaves as suspended for decision ingest inside the cancel window"
    );
    assert!(
        check_device_request_admission(
            &app,
            DEVICE_INGEST,
            false,
            Some((
                WireEncoding::Json,
                br#"{"deviceId":"dev","attempts":[{"id":"att-1"}]}"#,
            )),
        )
        .is_err(),
        "bulk and evidence ingest is deferred while deleting inside the cancel window"
    );
    assert!(
        check_device_request_admission(
            &app,
            grdr_wire::device_request::ROTATE_DEVICE_KEY_PATH,
            false,
            None,
        )
        .is_ok(),
        "device key rotation is admitted as Maintain while deleting inside the cancel window"
    );

    let fenced = tenant();
    schedule(&fenced, shifted(-1));
    assert!(
        check_device_request_admission(&fenced, DEVICE_INGEST, false, None).is_err(),
        "no write is admitted once the cancel window has ended"
    );
    assert!(
        fenced
            .operator_plane
            .cancel_deletion(fenced.org_id().as_str(), "opr_a")
            .await
            .is_err()
    );
    assert_eq!(
        fenced
            .organisation_directory
            .get(fenced.org_id())
            .unwrap()
            .unwrap()
            .state,
        OrganisationState::Deleting
    );
}

#[tokio::test]
async fn the_shred_waits_for_the_fence_after_the_cancel_window() {
    let app = tenant();
    let shred_after = shifted(-1);
    schedule(&app, shred_after);
    let fence = i64::try_from(app.limits.server.tenancy.shred_fence_s).unwrap();
    let inside_fence = shred_after
        .checked_add(SignedDuration::from_secs(fence - 1))
        .unwrap();
    assert!(
        app.operator_plane
            .sweep_deletions(inside_fence)
            .await
            .unwrap()
            .is_empty()
    );
    let early = app
        .operator_plane
        .shred_organisation(app.org_id(), inside_fence)
        .await
        .unwrap_err();
    assert_eq!(early.reason(), "ORGANISATION_LIFECYCLE_PRECONDITION");
    let past_fence = shred_after
        .checked_add(SignedDuration::from_secs(fence))
        .unwrap();
    assert_eq!(
        app.operator_plane
            .sweep_deletions(past_fence)
            .await
            .unwrap(),
        vec![app.org_id().clone()]
    );
}

#[tokio::test]
async fn a_lapsed_deletion_request_needs_a_new_second_operator() {
    let mut record =
        Organisation::new("Lapse Co", OwnerOfRecord::Customer, "acc_owner".into()).unwrap();
    record.deletion_proposal = Some(DeletionProposal {
        proposed_by: "opr_a".into(),
        proposed_at: shifted(-30 * 86_400),
    });
    let app = open(record);
    let org = app.org_id().as_str().to_owned();
    let renewed = app
        .operator_plane
        .request_deletion(&org, &org, "opr_b")
        .await
        .unwrap();
    assert_eq!(
        renewed.state,
        OrganisationState::Active,
        "a lapsed request is not a first approval"
    );
    assert_eq!(
        renewed.deletion_proposal.map(|p| p.proposed_by).as_deref(),
        Some("opr_b")
    );
    assert!(
        app.operator_plane
            .request_deletion(&org, &org, "opr_b")
            .await
            .is_err()
    );
    let scheduled = app
        .operator_plane
        .request_deletion(&org, &org, "opr_a")
        .await
        .unwrap();
    assert_eq!(scheduled.state, OrganisationState::Deleting);
}

#[tokio::test]
async fn the_audit_chain_records_only_changes_that_happened() {
    let app = tenant();
    let plane = &app.operator_plane;
    let before = audit_kinds(&app).len();
    let unknown = OrgId::new("org_01jzzzzzzzzzzzzzzzzzzzzzzz").unwrap();
    assert!(
        plane
            .change_organisation(
                &unknown,
                LifecycleChange::Suspend,
                "opr_a",
                "operator.organisation.suspended",
                |_| String::new()
            )
            .await
            .is_err()
    );
    plane
        .change_organisation(
            app.org_id(),
            LifecycleChange::Resume,
            "opr_a",
            "operator.organisation.resumed",
            |_| String::new(),
        )
        .await
        .unwrap();
    assert!(
        plane
            .cancel_deletion(app.org_id().as_str(), "opr_a")
            .await
            .is_err(),
        "nothing to cancel"
    );
    assert_eq!(
        audit_kinds(&app).len(),
        before,
        "no entry for a change that did not happen"
    );

    plane
        .change_organisation(
            app.org_id(),
            LifecycleChange::Suspend,
            "opr_a",
            "operator.organisation.suspended",
            |_| String::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        audit_kinds(&app).last().map(String::as_str),
        Some("operator.organisation.suspended")
    );
}

#[tokio::test]
async fn a_deleting_organisation_keeps_publishing_its_signing_keys() {
    let app = tenant();
    schedule(&app, shifted(3_600));
    let federation = crate::federation::FederationState::from_app(app.clone());
    assert!(
        federation.ensure_org_non_deleted().is_ok(),
        "relying parties keep the JWKS during the cancel window"
    );
    app.organisation_directory
        .change(
            app.org_id(),
            LifecycleChange::Shred {
                now: shifted(7_200),
            },
            "opr_a",
        )
        .unwrap();
    assert!(federation.ensure_org_non_deleted().is_err());
}

/// The REST routes are nested under `/v1`, so admission must read the path the client sent:
/// a suspended organisation still serves REST reads and refuses REST writes.
#[tokio::test]
async fn a_suspended_organisation_serves_rest_reads_only() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt as _;

    let app = tenant();
    app.organisation_directory
        .change(app.org_id(), LifecycleChange::Suspend, "opr_a")
        .unwrap();
    let security = crate::auth::ServerSecurityConfig {
        api_token: Some("console".into()),
        ..Default::default()
    };
    let router = crate::routes::build_console_router_with_security(app, None, security);
    let send = |method: &str, uri: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, "Bearer console")
            .header(header::CONTENT_TYPE, "application/json")
            .header("idempotency-key", "fence-rest-write")
            .body(Body::from(if method == "GET" { "" } else { "{}" }))
            .unwrap()
    };
    let read = router
        .clone()
        .oneshot(send("GET", "/v1/gitops-binding"))
        .await
        .unwrap();
    assert_eq!(read.status(), StatusCode::OK);
    let write = router
        .oneshot(send("POST", "/v1/policy-changes"))
        .await
        .unwrap();
    assert_eq!(write.status(), StatusCode::FORBIDDEN);
}

#[test]
fn a_deletion_needs_a_standing_proposal_from_another_operator_at_the_directory() {
    let record = Organisation::new("Quorum Co", OwnerOfRecord::Customer, "acc".into()).unwrap();
    let quorum = DeletionQuorum::Two {
        proposed_since: shifted(-3_600),
    };
    let request = LifecycleChange::RequestDeletion {
        shred_after: shifted(86_400),
        quorum,
    };
    assert!(record.apply(request, "opr_a").is_err(), "no proposal");

    let proposed = record
        .apply(
            LifecycleChange::ProposeDeletion { now: shifted(0) },
            "opr_a",
        )
        .unwrap()
        .unwrap();
    assert!(
        proposed.apply(request, "opr_a").is_err(),
        "the proposer alone"
    );
    let mut lapsed = proposed.clone();
    if let Some(proposal) = lapsed.deletion_proposal.as_mut() {
        proposal.proposed_at = shifted(-7_200);
    }
    assert!(lapsed.apply(request, "opr_b").is_err(), "a lapsed proposal");
    let deleting = proposed.apply(request, "opr_b").unwrap().unwrap();
    assert_eq!(deleting.state, OrganisationState::Deleting);
}

#[test]
fn a_cancellation_after_the_window_by_the_database_clock_is_refused() {
    let record = Organisation::new("Late Co", OwnerOfRecord::Customer, "acc".into()).unwrap();
    let shred_after = shifted(3_600);
    let deleting = record
        .apply(
            LifecycleChange::RequestDeletion {
                shred_after,
                quorum: DeletionQuorum::One,
            },
            "opr_a",
        )
        .unwrap()
        .unwrap();
    let late = shred_after
        .checked_add(SignedDuration::from_secs(1))
        .unwrap();
    assert!(
        deleting
            .apply(LifecycleChange::CancelDeletion { now: late }, "opr_a")
            .is_err(),
        "a replica whose own clock lags must not cancel after the window"
    );
    let restored = deleting
        .apply(LifecycleChange::CancelDeletion { now: shifted(0) }, "opr_a")
        .unwrap()
        .unwrap();
    assert_eq!(restored.state, OrganisationState::Active);
}

#[test]
fn a_replica_releases_only_its_own_shred_claim() {
    let app = tenant();
    let org = app.org_id().clone();
    let first = (*app.operator_plane).clone();
    let mut second = first.clone();
    second.replica_id = "grdr-server/other".into();
    let now = shifted(0);

    let version = first.claim_shred(&org, now).unwrap().unwrap();
    assert_eq!(second.claim_shred(&org, now).unwrap(), None, "claim held");

    // Released after a failed shred, the claim expires at once for the next replica.
    first
        .write_shred_claim(
            &org,
            super::kv::Expect::Version(version),
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
    let taken = second.claim_shred(&org, now).unwrap().unwrap();

    // A replica that lost its claim cannot drop the one that replaced it.
    first.drop_shred_claim(&org, version).unwrap();
    assert_eq!(first.claim_shred(&org, now).unwrap(), None);
    second.drop_shred_claim(&org, taken).unwrap();
    assert!(first.claim_shred(&org, now).unwrap().is_some());
}

#[tokio::test]
async fn shred_stops_and_cancels_work_when_claim_renewal_fails() {
    let app = tenant();
    let org = app.org_id().clone();
    let first = (*app.operator_plane).clone();
    let mut second = first.clone();
    second.replica_id = "grdr-server/taker".into();
    let now = shifted(0);

    let version = first.claim_shred(&org, now).unwrap().unwrap();
    // Simulate claim takeover by expiring and advancing the claim under another replica.
    first
        .write_shred_claim(
            &org,
            super::kv::Expect::Version(version),
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
    second.claim_shred(&org, now).unwrap().unwrap();

    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let finished_purge = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let started_ref = Arc::clone(&started);
    let finished_ref = Arc::clone(&finished_purge);

    let (result, _) = first
        .while_claimed_every(
            &org,
            version,
            std::time::Duration::from_millis(50),
            async move {
                started_ref.store(true, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                finished_ref.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok::<(), crate::connect_error::ApiError>(())
            },
        )
        .await;

    assert!(
        result.is_err(),
        "failed claim renewal must abort shred work"
    );
    assert!(started.load(std::sync::atomic::Ordering::SeqCst));
    assert!(
        !finished_purge.load(std::sync::atomic::Ordering::SeqCst),
        "purge work must be cancelled on claim renewal failure"
    );
}
