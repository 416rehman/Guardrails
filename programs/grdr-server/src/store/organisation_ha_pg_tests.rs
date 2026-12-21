// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Deleting organisations across two PostgreSQL replicas: only the event-store lease holder
//! shreds, every other replica then forgets its own copy of the organisation's local state
//! once, the initial organisation included, and a fenced organisation's sign-in routes are
//! refused on every replica.

use std::path::Path;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use grdr_ports::{JobPort as _, LeaseState, ProfileKind};
use grdr_rel_postgres::{PostgresConfig, PostgresRelationalStore};
use grdr_server_config::state_layout;
use jiff::{SignedDuration, Timestamp};
use tower::ServiceExt as _;

use super::organisation::{DeletionQuorum, LifecycleChange, OrganisationState};
use super::{AppState, StorageBackend};
use crate::auth::AuthPlane;
use crate::bff::Bff;

const CONSOLE_HOST: &str = "console.example.test";

fn replica(dir: &Path, name: &str) -> AppState {
    let tenant_dsn = std::env::var("GRDR_TEST_TENANT_POSTGRES_DSN").unwrap();
    let directory_dsn = std::env::var("GRDR_TEST_DIRECTORY_POSTGRES_DSN").unwrap();
    std::fs::create_dir_all(dir.join(name)).unwrap();
    let keys_config = serde_json::json!({
        "backend": "local",
        "key_file": dir.join("root.key").display().to_string(),
    })
    .to_string();
    AppState::init_with_boot_trust_and_org(
        ProfileKind::Ha,
        StorageBackend::Ha {
            postgres_dsn: tenant_dsn.into(),
            operator_postgres_dsn: directory_dsn.clone().into(),
            lake: grdr_server_config::ClusterLake::Dir(dir.join("objects")),
            state_dir: dir.join(name),
        },
        super::SeedMode::Empty,
        super::BackendTrust {
            keys_config: Some(&keys_config),
            ..super::BackendTrust::default()
        },
        Some("Replicated Co".into()),
        Some(&directory_dsn),
    )
    .unwrap()
}

fn after_the_fence(app: &AppState) -> Timestamp {
    let tenancy = &app.limits.server.tenancy;
    let window = i64::from(tenancy.deletion_cancel_window_days) * 86_400;
    let fence = i64::try_from(tenancy.shred_fence_s).unwrap();
    Timestamp::now()
        .checked_add(SignedDuration::from_secs(window + fence + 60))
        .unwrap()
}

async fn status_and_body(app: &AppState, method: &str, path: &str) -> (StatusCode, String) {
    let bff = Arc::new(
        Bff::new(
            app.clone(),
            AuthPlane::Console,
            format!("https://{CONSOLE_HOST}").parse().unwrap(),
        )
        .unwrap(),
    );
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, CONSOLE_HOST)
        .header(header::ORIGIN, format!("https://{CONSOLE_HOST}"))
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let response = bff
        .router(AuthPlane::Console)
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
#[ignore = "requires PostgreSQL with migrations and separate tenant and directory roles"]
async fn only_the_lease_holder_shreds_and_every_replica_forgets_the_initial_organisation() {
    let dir = std::env::temp_dir().join(format!("grdr-org-ha-{}", uuid::Uuid::now_v7()));
    let holder = replica(&dir, "a");
    let standby = replica(&dir, "b");
    let org = holder.org_id().clone();
    assert_eq!(
        standby.org_id(),
        &org,
        "both replicas serve the initial organisation"
    );
    let standby_dir = dir.join("b");
    assert!(!standby_dir.join(state_layout::SIGNING_KEY_FILE).exists());
    assert!(!standby_dir.join(state_layout::LAKE_KEK_FILE).exists());

    let plane = &holder.operator_plane;
    for actor in ["opr_a", "opr_b"] {
        plane
            .request_deletion(org.as_str(), org.as_str(), actor)
            .await
            .unwrap();
    }
    let later = after_the_fence(&holder);

    // The standby has the store open but not the lease: it leaves the shred to the holder.
    assert!(
        standby
            .operator_plane
            .sweep_deletions(later)
            .await
            .unwrap()
            .is_empty()
    );
    let record = holder.organisation_directory.get(&org).unwrap().unwrap();
    assert_eq!(record.state, OrganisationState::Deleting);

    assert_eq!(
        plane.sweep_deletions(later).await.unwrap(),
        vec![org.clone()]
    );
    assert!(
        dir.join("a")
            .join(state_layout::ORGANISATION_DELETED_FILE)
            .is_file()
    );
    let tenant_dsn = std::env::var("GRDR_TEST_TENANT_POSTGRES_DSN").unwrap();
    let tenant_db =
        PostgresRelationalStore::connect(PostgresConfig::parse_dsn(&tenant_dsn).unwrap()).unwrap();
    let lease = tenant_db
        .inspect_lease(&state_layout::event_store_lease(org.as_str()), 0)
        .unwrap();
    assert_eq!(lease.state, LeaseState::Vacant, "the lease row is purged");

    // The other replica removes its own copy of the initial organisation's state, once.
    standby.operator_plane.sweep_deletions(later).await.unwrap();
    assert!(!standby_dir.join(state_layout::SIGNING_KEY_FILE).exists());
    assert!(!standby_dir.join(state_layout::LAKE_KEK_FILE).exists());
    assert!(
        standby_dir
            .join(state_layout::ORGANISATION_DELETED_FILE)
            .is_file()
    );
    std::fs::write(
        standby_dir.join(state_layout::SIGNING_KEY_FILE),
        b"left alone",
    )
    .unwrap();
    standby.operator_plane.sweep_deletions(later).await.unwrap();
    assert!(
        standby_dir.join(state_layout::SIGNING_KEY_FILE).is_file(),
        "a replica that has forgotten the organisation does not purge again"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[ignore = "requires PostgreSQL with migrations and separate tenant and directory roles"]
async fn a_fenced_organisation_is_refused_sign_in_on_every_replica() {
    let dir = std::env::temp_dir().join(format!("grdr-org-ha-fence-{}", uuid::Uuid::now_v7()));
    let first = replica(&dir, "a");
    let second = replica(&dir, "b");
    let org = first.org_id().clone();
    let past = Timestamp::now()
        .checked_sub(SignedDuration::from_secs(60))
        .unwrap();
    first
        .organisation_directory
        .change(
            &org,
            LifecycleChange::RequestDeletion {
                shred_after: past,
                quorum: DeletionQuorum::One,
            },
            "opr_a",
        )
        .unwrap();
    for app in [&first, &second] {
        app.organisation_directory.confirm().unwrap();
        for (method, path) in [
            ("GET", "/bff/auth-methods"),
            ("POST", "/auth/webauthn/register/start"),
            ("POST", "/auth/logout"),
        ] {
            let (status, body) = status_and_body(app, method, path).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
            assert!(body.contains("current state"), "{path}: {body}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[ignore = "requires PostgreSQL with migrations and separate tenant and directory roles"]
async fn lake_hold_placed_on_lease_holder_blocks_standby_shred_after_release() {
    let dir = std::env::temp_dir().join(format!("grdr-org-ha-lake-{}", uuid::Uuid::now_v7()));
    let holder = replica(&dir, "a");
    let standby = replica(&dir, "b");
    let org = holder.org_id().clone();
    holder
        .storage
        .as_ref()
        .unwrap()
        .place_lake_hold(
            &org,
            &grdr_ports::LegalHoldRequest {
                hold_id: "lh-ha-pg".into(),
                scope: grdr_ports::LegalHoldScope {
                    tables: vec![grdr_ports::RetentionClass::Activity],
                    day_start: None,
                    day_end: None,
                    device_ids: Vec::new(),
                    root_session_ids: Vec::new(),
                },
                reason: "preserve".into(),
                incident_ref: None,
                created_by: "legal".into(),
                created_at_ms: Timestamp::now().as_millisecond(),
                expires_at_ms: None,
            },
        )
        .unwrap();
    holder.release_store_writer();

    standby
        .operator_plane
        .request_deletion(org.as_str(), org.as_str(), "opr_a")
        .await
        .unwrap_err();
    let _ = std::fs::remove_dir_all(&dir);
}
