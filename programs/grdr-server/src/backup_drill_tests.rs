// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator's backup drill backs up the real data directory, restores it into a scratch
//! folder and reports what it measured.

use grdr_proto::api::operator::{RunBackupDrillRequest, RunBackupDrillResponse};
use grdr_proto::common::BackupDrillStatus;
use grdr_server_config::state_layout::{BACKUP_SCRATCH_DIR, RELATIONAL_FILE};

use crate::routes;
use crate::store::{AppState, StorageBackend};
use crate::surfaces_tests::{OP_TOK, post_json, test_security};

const DRILL_PATH: &str = "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill";

fn drill_request(kind: &str) -> RunBackupDrillRequest {
    RunBackupDrillRequest {
        kind: kind.into(),
        note: Some("Quarterly check".into()),
    }
}

#[tokio::test]
async fn a_drill_on_a_disk_server_restores_a_real_backup_and_reports_what_it_measured() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-server-backup-drill-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::fleet_key::ensure_online_keys(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.clone()), true).unwrap();
    let operator_app =
        routes::build_operator_router_with_security(state.clone(), None, test_security());

    let mut digests = Vec::new();
    for kind in ["backup", "restore"] {
        let (status, response): (_, RunBackupDrillResponse) = post_json(
            &operator_app,
            DRILL_PATH,
            OP_TOK,
            true,
            &drill_request(kind),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let drill = response.drill.unwrap();
        assert_eq!(drill.kind, kind);
        assert_eq!(
            drill.status,
            BackupDrillStatus::Passed as i32,
            "{}",
            drill.note
        );
        assert_eq!(drill.snapshot_digest.len(), 64);
        assert!(drill.snapshot_digest.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(
            drill.record_count > 1,
            "the data directory holds several files"
        );
        assert!(
            drill.verified_tables >= 1,
            "the relational database was checked"
        );
        assert!(drill.duration_ms > 0);
        assert!(drill.note.contains("byte archive"), "{}", drill.note);
        assert!(drill.note.ends_with("Quarterly check"), "{}", drill.note);
        digests.push(drill.snapshot_digest);
    }
    assert_ne!(digests[0], digests[1], "each drill takes a new backup");
    let ledger = state.operator_audit_entries().unwrap();
    assert_eq!(
        ledger
            .iter()
            .filter(|entry| entry.kind == "operator.drill.backup")
            .count(),
        2
    );

    assert!(dir.join(RELATIONAL_FILE).is_file());
    let leftovers = std::fs::read_dir(dir.join(BACKUP_SCRATCH_DIR))
        .map(|listing| listing.count())
        .unwrap_or(0);
    assert_eq!(leftovers, 0, "the plaintext scratch copy is deleted");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_drill_that_cannot_restore_is_recorded_as_failed_not_passed() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-server-backup-drill-broken-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::fleet_key::ensure_online_keys(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.clone()), true).unwrap();
    let operator_app =
        routes::build_operator_router_with_security(state.clone(), None, test_security());
    std::fs::remove_file(dir.join(grdr_server_config::state_layout::SIGNING_KEY_FILE)).unwrap();

    let (status, response): (_, RunBackupDrillResponse) = post_json(
        &operator_app,
        DRILL_PATH,
        OP_TOK,
        true,
        &RunBackupDrillRequest {
            kind: "backup".into(),
            note: None,
        },
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let drill = response.drill.unwrap();
    assert_eq!(drill.status, BackupDrillStatus::Failed as i32);
    assert!(drill.snapshot_digest.is_empty());
    assert!(
        drill
            .note
            .contains(grdr_server_config::backup::CODE_BACKUP_SOURCE),
        "{}",
        drill.note
    );
    let _ = std::fs::remove_dir_all(&dir);
}
