// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator upgrade screen reports only what the server measured or read (#522).

use std::path::Path;

use axum::Router;
use axum::http::StatusCode;
use grdr_model::{Device, InstallProfile};
use grdr_proto::api::operator::{
    GetOperatorStateRequest, GetOperatorStateResponse, ResetTargetBreakerRequest,
    ResetTargetBreakerResponse, RunUpgradePreflightRequest, RunUpgradePreflightResponse,
};
use grdr_proto::common::{CompatOutcomeKind, TargetHealthStatus};

use crate::routes;
use crate::store::{AppState, StorageBackend};
use crate::surfaces_tests::{OP_TOK, post_json, post_raw_json, test_security};

const OPERATOR_SERVICE: &str = "/grdr.operator.v1alpha1.OperatorService";

struct Fixture {
    state: AppState,
    app: Router,
    dir: std::path::PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "grdr-operator-preflight-{label}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("init store");
        let app = routes::build_operator_router_with_security(state.clone(), None, test_security());
        Self { state, app, dir }
    }

    fn publish_release(&self, version: &str) {
        let releases = self.dir.join("releases");
        std::fs::create_dir_all(&releases).expect("releases folder");
        write_manifest(&releases, version);
    }

    async fn preflight(&self, target: &str) -> (StatusCode, String) {
        post_raw_json(
            &self.app,
            &format!("{OPERATOR_SERVICE}/RunUpgradePreflight"),
            Some(OP_TOK),
            true,
            &RunUpgradePreflightRequest {
                target_version: target.into(),
            },
        )
        .await
    }

    async fn probe(&self, target_id: &str) -> grdr_proto::api::operator::TargetHealthEntry {
        let (status, reset): (_, ResetTargetBreakerResponse) = post_json(
            &self.app,
            &format!("{OPERATOR_SERVICE}/ResetTargetBreaker"),
            OP_TOK,
            true,
            &ResetTargetBreakerRequest {
                target_id: target_id.into(),
            },
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        reset.target.expect("target")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn write_manifest(dir: &Path, version: &str) {
    let body = format!(
        r#"{{"schema_version":"grdr.release-manifest.v1","bundle_version":"{version}","channel":"stable","released_at":"2026-12-01T00:00:00Z","avoid":false,"wire_major":1,"schema_rev":1}}"#
    );
    std::fs::write(dir.join(format!("{version}.json")), body).expect("manifest");
}

fn device(id: &str, daemon_version: &str) -> Device {
    Device {
        id: id.into(),
        hostname: format!("{id}-host"),
        os: "linux".into(),
        arch: "x86_64".into(),
        install_profile: InstallProfile::Protected,
        daemon_version: daemon_version.into(),
        online: true,
        hook_effective: true,
        agents: vec![],
        mcp_servers: vec![],
        artifacts: vec![],
        user_id: None,
        user_display: None,
        last_seen: jiff::Timestamp::now(),
        public_key: None,
        last_refusal: None,
        telemetry: Default::default(),
    }
}

fn parse(body: &str) -> RunUpgradePreflightResponse {
    serde_json::from_str(body).unwrap_or_else(|err| panic!("decode: {err}: {body}"))
}

#[tokio::test]
async fn a_fresh_server_reports_nothing_it_did_not_measure() {
    let fx = Fixture::new("fresh");
    let (status, state): (_, GetOperatorStateResponse) = post_json(
        &fx.app,
        &format!("{OPERATOR_SERVICE}/GetOperatorState"),
        OP_TOK,
        false,
        &GetOperatorStateRequest {},
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state.target_version, "");
    assert!(state.preflight_matrix.is_empty());
    assert!(state.drills.is_empty());
    assert!(!state.targets.is_empty());
    for target in &state.targets {
        assert_eq!(
            target.status,
            TargetHealthStatus::Unspecified as i32,
            "{}",
            target.id
        );
        assert_eq!(target.latency_ms, 0, "{}", target.id);
        assert_eq!(target.failure_count, 0, "{}", target.id);
        assert!(target.last_checked_at.is_empty(), "{}", target.id);
    }
}

#[tokio::test]
async fn two_minors_ahead_passes_three_fails_and_an_unknown_release_is_refused() {
    let fx = Fixture::new("hops");
    fx.publish_release("0.3.0");
    fx.publish_release("0.4.0");

    let (status, body) = fx.preflight("0.3.0").await;
    assert_eq!(status, StatusCode::OK);
    assert!(parse(&body).overall_compatible, "{body}");

    let (status, body) = fx.preflight("0.4.0").await;
    assert_eq!(status, StatusCode::OK);
    let three = parse(&body);
    assert!(!three.overall_compatible);
    let hop = three
        .preflight_matrix
        .iter()
        .find(|row| row.component == "upgrade-path")
        .expect("upgrade-path row");
    assert_eq!(hop.status, CompatOutcomeKind::Incompatible as i32);
    assert!(hop.remediation.contains("0.3.0"), "{}", hop.remediation);

    for unknown in ["1.9.0", "0.1.1"] {
        let (status, body) = fx.preflight(unknown).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{unknown}: {body}");
        assert!(body.contains("not in the release catalogue"), "{body}");
    }
}

#[tokio::test]
async fn a_server_with_no_catalogue_refuses_every_target() {
    let fx = Fixture::new("empty-catalogue");
    let (status, _) = fx.preflight("0.2.0").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn preflight_reports_each_fleet_version_and_flags_the_one_outside_the_window() {
    let fx = Fixture::new("fleet");
    fx.publish_release("0.3.0");
    {
        let mut guard = fx.state.inner.write().await;
        guard.devices.push(device("dev-near", "0.1.0"));
        guard.devices.push(device("dev-far", "0.0.5"));
    }
    let (status, body) = fx.preflight("0.3.0").await;
    assert_eq!(status, StatusCode::OK);
    let result = parse(&body);
    let near = result
        .preflight_matrix
        .iter()
        .find(|row| row.component == "daemon-fleet 0.1.0")
        .expect("near row");
    assert_eq!(near.status, CompatOutcomeKind::Compatible as i32);
    let far = result
        .preflight_matrix
        .iter()
        .find(|row| row.component == "daemon-fleet 0.0.5")
        .expect("far row");
    assert_eq!(far.status, CompatOutcomeKind::Incompatible as i32);
    assert!(far.remediation.contains("0.1.0"), "{}", far.remediation);
    assert!(!result.overall_compatible);
}

#[tokio::test]
async fn object_store_health_fails_when_its_folder_is_removed() {
    let fx = Fixture::new("object-store");
    let healthy = fx.probe("target-object-store").await;
    assert_eq!(
        healthy.status,
        TargetHealthStatus::Healthy as i32,
        "{}",
        healthy.detail
    );
    assert!(healthy.latency_ms > 0);

    let blobs = fx
        .state
        .storage
        .as_ref()
        .expect("disk storage")
        .blobs_dir()
        .expect("local blobs dir")
        .to_path_buf();
    std::fs::remove_dir_all(&blobs).expect("remove object store folder");

    let failed = fx.probe("target-object-store").await;
    assert_eq!(failed.status, TargetHealthStatus::Degraded as i32);
    assert_eq!(failed.circuit_state, "half_open");
    assert_eq!(failed.failure_count, 1);
    assert!(failed.detail.contains("not writable"), "{}", failed.detail);
}

#[tokio::test]
async fn a_database_whose_schema_check_failed_blocks_the_upgrade() {
    let fx = Fixture::new("schema");
    fx.publish_release("0.3.0");
    let (_, body) = fx.preflight("0.3.0").await;
    let healthy = parse(&body);
    assert!(healthy.overall_compatible, "{body}");
    assert!(healthy.preflight_matrix.iter().any(|row| {
        row.component == "database-schema" && row.status == CompatOutcomeKind::Compatible as i32
    }));

    *fx.state.schema_health.write().await = Err(grdr_model::CodedError::new(
        "GRDR-STORE-0003",
        "The database schema is newer than this server understands.",
        "Upgrade the server before the database.",
    ));
    let (status, body) = fx.preflight("0.3.0").await;
    assert_eq!(status, StatusCode::OK);
    let blocked = parse(&body);
    assert!(!blocked.overall_compatible);
    let row = blocked
        .preflight_matrix
        .iter()
        .find(|row| row.component == "database-schema")
        .expect("database-schema row");
    assert_eq!(row.status, CompatOutcomeKind::Incompatible as i32);
    assert_eq!(row.remediation, "Upgrade the server before the database.");
}
