// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Two server replicas on one PostgreSQL database share operator state (`D-70`): it lives
//! beside the organisation directory under the operator role, and an `If-Match` read on either
//! replica is refused once the other changed the state.

use std::sync::OnceLock;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use grdr_ports::{KvSnapshotRepo as _, OperatorKvRepo as _, ProfileKind};
use grdr_proto::api::operator::{GetOperatorStateRequest, StageConfigRevisionRequest};
use serde_json::Value;
use tower::ServiceExt as _;

use crate::auth::ServerSecurityConfig;
use crate::routes;
use crate::store::{AppState, BackendTrust, SeedMode, StorageBackend};

const OPERATOR_TOKEN: &str = "ha-operator-token";
const STATE_RPC: &str = "/grdr.operator.v1alpha1.OperatorService/GetOperatorState";
const STAGE_RPC: &str = "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision";
static HA_PG_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

struct LeaseCleanup<'a>(&'a AppState);

impl Drop for LeaseCleanup<'_> {
    fn drop(&mut self) {
        if let Some(storage) = &self.0.storage {
            storage.release_store_writer();
        }
    }
}

fn ha_transport_policy() -> grdr_ports::transport::BackendTransportPolicy {
    grdr_ports::transport::BackendTransportPolicy::for_profile(ProfileKind::Ha).unwrap()
}

/// Applies the schema first when `GRDR_TEST_POSTGRES_OWNER_DSN` names the migration owner, so
/// the tests also run against an empty database.
fn ensure_schema(dsn: &str) {
    if let Ok(owner) = std::env::var("GRDR_TEST_POSTGRES_OWNER_DSN") {
        grdr_rel_postgres::PostgresRelationalStore::apply_schema_for_runtime_with_ca(
            dsn,
            &owner,
            ha_transport_policy(),
            None,
            grdr_ports::SchemaApply::Additive,
        )
        .unwrap();
    }
}

/// The operator realm's own login, which holds `operator_kv` and nothing else.
fn operator_dsn() -> String {
    std::env::var("GRDR_TEST_POSTGRES_OPERATOR_DSN").unwrap()
}

async fn begin_ha_pg_test(
    prefix: &str,
) -> (
    tokio::sync::MutexGuard<'static, ()>,
    String,
    String,
    std::path::PathBuf,
) {
    let guard = HA_PG_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    let tenant_dsn = std::env::var("GRDR_TEST_POSTGRES_DSN").unwrap();
    let directory_dsn = operator_dsn();
    ensure_schema(&tenant_dsn);
    let cfg = grdr_rel_postgres::PostgresConfig::parse_dsn(&directory_dsn)
        .unwrap()
        .with_transport_policy(ha_transport_policy());
    let pg = grdr_rel_postgres::PostgresOperatorStore::connect(cfg).unwrap();
    for &ns in grdr_ports::operator_namespaces::OPERATOR_ONLY_NAMESPACES {
        for (key, _) in pg.list_operator_kv(ns).unwrap() {
            pg.delete_operator_kv(ns, &key).unwrap();
        }
    }
    let runtime_cfg = grdr_rel_postgres::PostgresConfig::parse_dsn(&tenant_dsn)
        .unwrap()
        .with_transport_policy(ha_transport_policy());
    let runtime_pg = grdr_rel_postgres::PostgresRelationalStore::connect(runtime_cfg).unwrap();
    let installation = grdr_ports::SingleCtx::new(
        grdr_ports::OrgId::new(grdr_server_config::state_layout::EMBEDDED_ORG_ID).unwrap(),
    );
    for secret in grdr_keys::ServerSecret::ALL {
        runtime_pg
            .delete_kv(
                &installation,
                grdr_keys::SERVER_SECRETS_NAMESPACE,
                secret.record_name(),
            )
            .unwrap();
    }
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::now_v7()));
    (guard, tenant_dsn, directory_dsn, dir)
}

/// One replica of a cluster. Replicas share the cluster's `operator.key` and root Keys back end
/// (`root.key`); none keeps a signing key or lake KEK file on disk.
fn replica(
    tenant_dsn: &str,
    directory_dsn: &str,
    dir: &std::path::Path,
    name: &str,
) -> (AppState, Router) {
    ensure_schema(tenant_dsn);
    let cluster_key = dir.join("cluster-operator.key");
    let key_file = dir
        .join(name)
        .join(grdr_server_config::state_layout::OPERATOR_KEY_FILE);
    if let Ok(key) = std::fs::read(&cluster_key) {
        std::fs::create_dir_all(dir.join(name)).unwrap();
        grdr_crypto::write_private_key_bytes(
            &key_file,
            &key,
            grdr_crypto::KeyFileScope::User,
            false,
        )
        .unwrap();
    }
    let keys_config = serde_json::json!({
        "backend": "local",
        "key_file": dir.join("root.key").display().to_string(),
    })
    .to_string();
    let backend = StorageBackend::Ha {
        postgres_dsn: tenant_dsn.to_owned().into(),
        operator_postgres_dsn: directory_dsn.to_owned().into(),
        lake: grdr_server_config::ClusterLake::Dir(dir.join("objects")),
        state_dir: dir.join(name),
    };
    let state = AppState::init_with_boot_trust_and_org(
        ProfileKind::Ha,
        backend,
        SeedMode::Empty,
        BackendTrust {
            keys_config: Some(&keys_config),
            ..BackendTrust::default()
        },
        Some("Operator HA".into()),
        Some(directory_dsn),
    )
    .unwrap();
    if !cluster_key.exists() {
        std::fs::write(&cluster_key, std::fs::read(&key_file).unwrap()).unwrap();
    }
    for secret_file in [
        grdr_server_config::state_layout::SIGNING_KEY_FILE,
        grdr_server_config::state_layout::LAKE_KEK_FILE,
    ] {
        assert!(
            !dir.join(name).join(secret_file).exists(),
            "a replica kept {secret_file}"
        );
    }
    let security = ServerSecurityConfig {
        operator_token: Some(OPERATOR_TOKEN.into()),
        ..Default::default()
    };
    let app = routes::build_operator_router_with_security(state.clone(), None, security);
    (state, app)
}

async fn call(
    app: &Router,
    path: &str,
    if_match: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let auth_header = format!("Bearer {OPERATOR_TOKEN}");
    let raw = body.to_string();
    let src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &auth_header),
        ("content-type", "application/json"),
        ("connect-protocol-version", "1"),
    ]);
    let confirm = crate::confirm::test_support::preview_confirm_headers(
        app,
        axum::http::Method::POST,
        path,
        &src,
        raw.as_bytes(),
    )
    .await;
    let mut request = Request::post(path)
        .header(header::AUTHORIZATION, auth_header)
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1");
    for (k, v) in confirm {
        request = request.header(k, v);
    }
    if let Some(tag) = if_match {
        request = request.header(header::IF_MATCH, tag);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(raw)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn etag(app: &Router) -> String {
    let (status, body) = call(
        app,
        STATE_RPC,
        None,
        serde_json::to_value(GetOperatorStateRequest {}).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["revision"]["etag"].as_str().unwrap().to_owned()
}

fn stage(summary: &str) -> Value {
    serde_json::to_value(StageConfigRevisionRequest {
        capture_level: "metadata-only".into(),
        privacy_profile: "standard".into(),
        retention_preset: "default".into(),
        otlp_enabled: false,
        release_channel: "stable".into(),
        summary: summary.into(),
    })
    .unwrap()
}

#[tokio::test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN (runtime role) and GRDR_TEST_POSTGRES_OPERATOR_DSN (operator role) on a disposable PostgreSQL database; GRDR_TEST_POSTGRES_OWNER_DSN applies the schema"]
async fn postgres_replicas_fence_operator_writes_and_refuse_stale_etags() {
    let (_guard, tenant_dsn, directory_dsn, dir) = begin_ha_pg_test("grdr-operator-ha").await;
    let (writer, app_a) = replica(&tenant_dsn, &directory_dsn, &dir, "a");
    let _writer_guard = LeaseCleanup(&writer);
    let (standby, app_b) = replica(&tenant_dsn, &directory_dsn, &dir, "b");
    let _standby_guard = LeaseCleanup(&standby);

    let seen = etag(&app_a).await;
    assert_eq!(
        etag(&app_b).await,
        seen,
        "both replicas read one operator state"
    );
    let (status, body) = call(&app_a, STAGE_RPC, Some(&seen), stage("Writer stage")).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = call(&app_b, STAGE_RPC, Some(&seen), stage("Stale on b")).await;
    assert!(
        matches!(
            status,
            StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED
        ),
        "the other replica's write makes this ETag stale: {status} {body}"
    );
    let fresh = etag(&app_b).await;
    assert_ne!(fresh, seen);
    let (status, body) = call(&app_b, STAGE_RPC, Some(&fresh), stage("Fresh on b")).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "either replica writes with a fresh ETag: {body}"
    );
    let (status, _) = call(&app_a, STAGE_RPC, Some(&fresh), stage("Stale on a")).await;
    assert_ne!(status, StatusCode::OK, "b's write makes a's ETag stale");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN (runtime role) and GRDR_TEST_POSTGRES_OPERATOR_DSN (operator role) on a disposable PostgreSQL database; GRDR_TEST_POSTGRES_OWNER_DSN applies the schema"]
async fn postgres_ceiling_applied_on_one_replica_narrows_reads_on_the_other() {
    use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
    use grdr_model::IdentityMode;

    let (_guard, tenant_dsn, directory_dsn, dir) = begin_ha_pg_test("grdr-ceiling-ha").await;
    let (writer, _) = replica(&tenant_dsn, &directory_dsn, &dir, "a");
    let _writer_guard = LeaseCleanup(&writer);
    let (other, _) = replica(&tenant_dsn, &directory_dsn, &dir, "b");
    let _other_guard = LeaseCleanup(&other);
    other.inner.write().await.privacy.identity_mode = IdentityMode::Named;
    let operator = AuthContext {
        principal_id: "op-admin".into(),
        tenant_id: "operator-realm".into(),
        plane: AuthPlane::Operator,
        kind: PrincipalKind::Person,
        roles: vec![crate::access::PLATFORM_OPERATOR_ROLE.into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    };
    let mut works_council: StageConfigRevisionRequest =
        serde_json::from_value(stage("Works council ceiling")).unwrap();
    works_council.privacy_profile = "works-council".into();
    let (staged, _) = writer
        .stage_config_revision(works_council, &operator, None)
        .await
        .unwrap();
    writer
        .apply_config_revision(&staged.revision_id, &operator, None)
        .await
        .unwrap();

    other.sync_operator_ceiling().await.unwrap();
    assert_eq!(
        other
            .inner
            .read()
            .await
            .effective_privacy_for(crate::store::organisation_tests::FIXTURE_ID)
            .identity_mode,
        IdentityMode::Pseudonymous,
        "the replica that did not serve the apply enforces the ceiling"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
