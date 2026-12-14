// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Every read RPC in the method registry, sent to organisation A's router with organisation B's
//! credential, must refuse it and never return A's records: the credential and Cedar boundary
//! between organisations. The list comes from the registry, so a new read RPC is covered as soon
//! as it is declared. Row isolation inside shared PostgreSQL is proved against a live database
//! by `grdr-rel-postgres` (`live_schema_tests`, `outbox_live`), where row-level security is real.

use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use grdr_model::{AuditEntry, Finding, FindingClass, FindingLifecycle, FindingSeverity};
use grdr_proto::common::{IdempotencyLevel, MethodDescriptor, served_methods};
use jiff::Timestamp;
use tower::ServiceExt as _;

use super::AppState;
use super::organisation_tests::tenant;
use super::users::DirectoryUserRecord;
use crate::auth::{
    AuthPlane, ConfirmAssertion, PrincipalIdentity, PrincipalKind, ServerSecurityConfig,
};

const CANARY: &str = "isolation-canary-a";
const PEOPLE: &str = "/grdr.api.tenancy.v1alpha1.UserService/ListUsers";
const CALL_LIMIT: Duration = Duration::from_secs(5);

fn reads() -> impl Iterator<Item = &'static MethodDescriptor> {
    served_methods()
        .filter(|method| method.idempotency == IdempotencyLevel::NoSideEffects)
        .filter(|method| !method.path.starts_with("/grdr.operator."))
}

fn full_access(app: &AppState) -> PrincipalIdentity {
    PrincipalIdentity {
        tenant_id: app.org_id().to_string(),
        principal_id: "acc_reader".into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: crate::access::all_builtin_roles(grdr_schema::access::Realm::Console),
        assurance: ConfirmAssertion::None,
    }
}

async fn seed_canary(app: &AppState) {
    let mut store = app.inner.write().await;
    store.user_directory.push(DirectoryUserRecord {
        id: format!("usr_{CANARY}"),
        display_name: CANARY.into(),
        email: format!("{CANARY}@example.invalid"),
        department: CANARY.into(),
        idp_source: String::new(),
        pseudonym_id: format!("p_{CANARY}"),
    });
    store.audit.push(AuditEntry {
        organisation: None,
        policy_change: None,
        id: format!("audit_{CANARY}"),
        timestamp: Timestamp::now(),
        kind: "organisation.test".into(),
        actor: CANARY.into(),
        summary: CANARY.into(),
        target: CANARY.into(),
    });
    store.findings.push(Finding {
        organisation: None,
        id: format!("fnd_{CANARY}"),
        session_id: format!("ses_{CANARY}"),
        device_id: format!("dev_{CANARY}"),
        device_name: CANARY.into(),
        agent_name: CANARY.into(),
        class: FindingClass::PolicyViolation,
        finding_class_other: None,
        severity: FindingSeverity::High,
        lifecycle: FindingLifecycle::Open,
        rule_id: None,
        title: CANARY.into(),
        summary: CANARY.into(),
        target: CANARY.into(),
        detected_at: Timestamp::now(),
    });
    app.persist_store(&mut store).unwrap();
}

async fn call(router: &Router, path: &str, token: &str) -> Option<(StatusCode, String)> {
    let mut request = Request::post(path).header("content-type", "application/json");
    if !token.is_empty() {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = request.body(Body::from("{}")).unwrap();
    let response = tokio::time::timeout(CALL_LIMIT, router.clone().oneshot(request))
        .await
        .ok()?
        .unwrap();
    let status = response.status();
    let body = tokio::time::timeout(CALL_LIMIT, to_bytes(response.into_body(), 8 * 1024 * 1024))
        .await
        .ok()?
        .unwrap();
    Some((status, String::from_utf8_lossy(&body).into_owned()))
}

#[tokio::test]
async fn no_read_rpc_returns_another_organisations_records() {
    let a = tenant("Alpha", "acc_a");
    let b = tenant("Beta", "acc_b");
    seed_canary(&a).await;
    let mut security = ServerSecurityConfig::default();
    security
        .principal_tokens
        .insert("a".into(), full_access(&a));
    security
        .principal_tokens
        .insert("b".into(), full_access(&b));
    let router_a = crate::routes::build_console_router_with_security(a.clone(), None, security);
    let org_a = a.org_id().as_str();

    let (status, own) = call(&router_a, PEOPLE, "a").await.unwrap();
    assert_eq!(status, StatusCode::OK, "{own}");
    assert!(
        own.contains(CANARY),
        "the canary must be readable by its own organisation"
    );

    let mut checked = 0_usize;
    for method in reads() {
        let Some((status, body)) = call(&router_a, method.path, "b").await else {
            panic!("{} did not answer", method.path);
        };
        assert!(
            !body.contains(CANARY) && !body.contains(org_a),
            "{} returned organisation A's records to organisation B: {status}",
            method.path
        );
        if status.is_success() {
            let anonymous = call(&router_a, method.path, "")
                .await
                .map(|(status, _)| status);
            assert!(
                anonymous.is_some_and(|status| status.is_success()),
                "{} accepted organisation B's credential on organisation A: {status}",
                method.path
            );
        }
        checked = checked.saturating_add(1);
    }
    assert!(checked > 20, "the registry lists only {checked} read RPCs");
}

/// The operator store sits beside the organisation directory, not in any tenant database, so a
/// record a tenant writes is invisible to it under every namespace and key.
#[test]
fn the_operator_plane_cannot_read_tenant_kv() {
    use grdr_ports::ProfileKind;
    use grdr_ports::operator_namespaces::OPERATOR_ONLY_NAMESPACES;

    use super::StorageBackend;
    use super::kv::{Expect, KvError, Versioned};

    let dir = std::env::temp_dir().join(format!("grdr-op-kv-{}", uuid::Uuid::now_v7().simple()));
    let app = AppState::init_with_profile(
        ProfileKind::Embedded,
        StorageBackend::Disk(dir.clone()),
        false,
        Some("Tenant Co".into()),
        None,
    )
    .unwrap();
    let raw_canary = serde_json::to_string(&Versioned {
        version: 1,
        value: CANARY,
    })
    .unwrap();
    let storage = app.storage.as_ref().unwrap();
    for ns in OPERATOR_ONLY_NAMESPACES {
        let Err(KvError::Storage(err)) = app.kv.put(ns, CANARY, Expect::Any, &CANARY) else {
            panic!("tenant KV must reject operator-only namespace {ns}");
        };
        assert_eq!(err.code, grdr_model::error::CODE_POLICY_DENIED);
        assert!(storage.kv_insert(ns, CANARY, &raw_canary).unwrap());
    }
    app.kv
        .put("settings", CANARY, Expect::Any, &CANARY)
        .unwrap();
    for ns in OPERATOR_ONLY_NAMESPACES.iter().copied().chain(["settings"]) {
        assert!(
            app.operator_plane
                .kv
                .get::<String>(ns, CANARY)
                .unwrap()
                .is_none(),
            "the operator store read tenant {ns}"
        );
        assert!(
            app.operator_plane
                .kv
                .list::<serde_json::Value>(ns, "")
                .unwrap()
                .iter()
                .all(|(_, entry)| entry.value != CANARY),
            "the operator store listed tenant {ns}"
        );
    }
    drop(app);
    let _ = std::fs::remove_dir_all(&dir);
}
