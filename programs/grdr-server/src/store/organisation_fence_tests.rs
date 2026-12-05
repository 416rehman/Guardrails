// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The end of a deletion's cancel window fences the organisation on every replica before the
//! shred purges it, and the operator audit chain records only lifecycle changes that happened.

use std::sync::Arc;

use grdr_ports::OrgId;
use jiff::{SignedDuration, Timestamp};

use super::organisation::{
    DeletionProposal, LifecycleChange, Organisation, OrganisationDirectory, OrganisationState,
    OwnerOfRecord,
};
use super::{AppState, StorageBackend};
use crate::auth::{DEVICE_INGEST, check_device_admission};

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
            LifecycleChange::RequestDeletion { shred_after },
            "opr_a",
        )
        .unwrap();
}

fn audit_kinds(app: &AppState) -> Vec<String> {
    app.operator_plane
        .audit_snapshot()
        .unwrap()
        .into_iter()
        .map(|entry| entry.kind)
        .collect()
}

#[tokio::test]
async fn the_end_of_the_cancel_window_refuses_device_writes_and_cancellation() {
    let app = tenant();
    schedule(&app, shifted(3_600));
    assert!(
        check_device_admission(&app, DEVICE_INGEST, false).is_ok(),
        "deleting behaves as suspended inside the cancel window"
    );

    let fenced = tenant();
    schedule(&fenced, shifted(-1));
    assert!(
        check_device_admission(&fenced, DEVICE_INGEST, false).is_err(),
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
