// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use serde_json::json;
use uuid::Uuid;

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion};
use crate::routes::gitops::types::{CreatePolicyChangeRequest, PolicyChangeOp};
use crate::routes::gitops::{GitopsStore, PolicyChangeState};
use crate::store::{AppState, StorageBackend};

use super::idempotency::{IdempotencyCache, IdempotencyLookup};
use super::webhooks::{CreateWebhookEndpointRequest, WebhookSigningAlg, WebhookStore};

const SEAL_DOMAIN: &str = "grdr.test.durability.seal";

fn temp_state_dir() -> PathBuf {
    std::env::temp_dir().join(format!("grdr-durable-{}", Uuid::now_v7().simple()))
}

fn auth(tenant: &str) -> AuthContext {
    AuthContext {
        principal_id: "alice".into(),
        tenant_id: tenant.into(),
        plane: AuthPlane::Console,
        kind: crate::auth::PrincipalKind::ServiceAccount,
        roles: crate::access::all_builtin_roles(grdr_schema::access::Realm::Console),
        token_scopes: vec![],
        confirmation: ConfirmAssertion::StepUpVerified,
    }
}

fn webhooks(state: &AppState) -> WebhookStore {
    WebhookStore::new(
        state.kv.clone(),
        state.limits.clone(),
        state.signing_key.derive_aead_key(SEAL_DOMAIN),
    )
}

#[tokio::test]
async fn policy_changes_webhooks_and_idempotency_records_survive_a_restart() {
    let dir = temp_state_dir();
    let (change_id, endpoint_id, key) = {
        let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
        let gitops = GitopsStore::new(state.kv.clone(), state.limits.clone());
        let change = gitops
            .create_change(
                &auth("org-1"),
                CreatePolicyChangeRequest {
                    title: "survives".into(),
                    description: String::new(),
                    proposer_kind: None,
                    source_ref: String::new(),
                    operations: vec![PolicyChangeOp::DeleteRule {
                        rule_id: "custom.none".into(),
                    }],
                },
                false,
            )
            .await
            .unwrap();
        let (endpoint, _) = webhooks(&state)
            .create_endpoint(
                "org-1",
                CreateWebhookEndpointRequest {
                    url: "https://hooks.example.com/durable".into(),
                    topics: vec![],
                    signing_algorithm: WebhookSigningAlg::Ed25519,
                },
            )
            .await
            .unwrap();
        let cache = IdempotencyCache::new(state.kv.clone(), state.limits.clone());
        let key = IdempotencyCache::composite_key("org-1", "alice", "POST", "/v1/rules", "k-1");
        assert!(matches!(
            cache.begin("org-1", &key, b"{}").await,
            IdempotencyLookup::Miss
        ));
        cache
            .finish("org-1", &key, b"{}", 200, None, b"{\"ok\":true}")
            .await
            .unwrap();
        (change.id, endpoint.id, key)
    };

    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let gitops = GitopsStore::new(state.kv.clone(), state.limits.clone());
    let reread = gitops.get_change(&auth("org-1"), &change_id).await.unwrap();
    assert_eq!(reread.state, PolicyChangeState::Draft);
    assert!(
        gitops.get_change(&auth("org-2"), &change_id).await.is_err(),
        "another tenant must not see the change"
    );

    let store = webhooks(&state);
    let (_, signed) = store
        .prepare_signed_test_delivery("org-1", &endpoint_id)
        .await
        .expect("the sealed signing secret opens after a restart");
    assert!(signed.webhook_signature.starts_with("v1a,"));

    let cache = IdempotencyCache::new(state.kv.clone(), state.limits.clone());
    match cache.begin("org-1", &key, b"{}").await {
        IdempotencyLookup::Replay { status, body, .. } => {
            assert_eq!(status, 200);
            assert_eq!(body, json!({ "ok": true }).to_string().into_bytes());
        }
        other => panic!("expected replay after restart, got {other:?}"),
    }
    drop(state);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn in_flight_idempotency_records_are_never_evicted_by_the_tenant_quota() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let mut limits = (*state.limits).clone();
    limits.server.rest.idempotency_entries_per_tenant = 2;
    let cache = IdempotencyCache::new(state.kv.clone(), std::sync::Arc::new(limits));
    for n in 0..2 {
        let key =
            IdempotencyCache::composite_key("org-1", "alice", "POST", "/v1/rules", &n.to_string());
        assert!(matches!(
            cache.begin("org-1", &key, b"{}").await,
            IdempotencyLookup::Miss
        ));
    }
    let third = IdempotencyCache::composite_key("org-1", "alice", "POST", "/v1/rules", "third");
    assert!(matches!(
        cache.begin("org-1", &third, b"{}").await,
        IdempotencyLookup::QuotaExceeded
    ));
    let other_tenant = IdempotencyCache::composite_key("org-2", "bob", "POST", "/v1/rules", "x");
    assert!(matches!(
        cache.begin("org-2", &other_tenant, b"{}").await,
        IdempotencyLookup::Miss
    ));
}
