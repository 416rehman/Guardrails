// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Async operations in a cluster live in the PostgreSQL job journal under row-level
//! security: one organisation never reads or cancels another's.

use std::sync::Arc;

use grdr_model::eval::FourBucketSummary;
use grdr_ports::{JobEnqueueOutcome, JobEnqueueRequest, JobPort, JobState, OrgId, SingleCtx};
use grdr_rel_postgres::{PostgresConfig, PostgresRelationalStore};

use grdr_schema::access::Realm;

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::store::operations::OperationJournal;
use crate::store::{EmbeddedStorage, LeaseConfig};

use super::store::GitopsStore;

fn operator(tenant: &str) -> AuthContext {
    AuthContext {
        principal_id: format!("{tenant}-admin"),
        tenant_id: tenant.into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::ServiceAccount,
        roles: crate::access::all_builtin_roles(Realm::Console),
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    }
}

fn summary() -> FourBucketSummary {
    FourBucketSummary {
        matched: 3,
        almost_matched: 1,
        not_matched: 9,
        not_evaluable: 0,
        watch_days: 7,
        median_prompts_per_dev_day: 4,
        p95_prompts_per_dev_day: 11,
        promotion_ready: false,
    }
}

#[tokio::test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN pointing to a disposable, schema-applied PostgreSQL database"]
async fn operations_stay_inside_their_organisation_on_postgres() {
    let dsn = std::env::var("GRDR_TEST_POSTGRES_DSN").unwrap();
    let pg = Arc::new(
        PostgresRelationalStore::connect(
            PostgresConfig::parse_dsn(&dsn)
                .unwrap()
                .with_transport_policy(
                    grdr_ports::transport::BackendTransportPolicy::AdapterDefault,
                ),
        )
        .unwrap(),
    );
    pg.check_runtime_schema().unwrap();
    let dir = std::env::temp_dir().join(format!("grdr-gitops-pg-{}", uuid::Uuid::now_v7()));
    let jobs: Arc<dyn JobPort + Send + Sync> = pg.clone();
    let lease = LeaseConfig {
        holder: format!("grdr-server/test/{}", uuid::Uuid::now_v7()),
        ttl: std::time::Duration::from_secs(15),
        renew: std::time::Duration::from_secs(5),
        start: crate::store::LeaseStart::AwaitExpiry,
    };
    let storage = Arc::new(
        EmbeddedStorage::open_on_jobs(
            &dir,
            &grdr_ports::OrgId::new("org_gitops_pg").unwrap(),
            jobs,
            lease,
        )
        .unwrap(),
    );
    let limits = Arc::new(grdr_schema::limits::load_embedded_limits().unwrap());
    let store = GitopsStore::over_storage(Some(storage.clone()), limits.clone()).unwrap();
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let (tenant_a, tenant_b) = (format!("org-a-{suffix}"), format!("org-b-{suffix}"));
    let (alice, bob) = (operator(&tenant_a), operator(&tenant_b));

    let simulated = store
        .record_simulation_job(&tenant_a, "change-1", &summary())
        .unwrap()
        .unwrap();
    let seen = store.get_operation(&alice, &simulated).await.unwrap();
    assert_eq!(seen.unwrap()["state"]["state"], "completed");
    assert!(
        store
            .get_operation(&bob, &simulated)
            .await
            .unwrap()
            .is_none()
    );

    let ctx = SingleCtx::new(OrgId::new(tenant_a.clone()).unwrap());
    let JobEnqueueOutcome::Enqueued(queued) = storage
        .jobs()
        .enqueue(
            &ctx,
            &JobEnqueueRequest {
                kind: "policy_change.simulate".into(),
                idempotency_key: format!("pending-{suffix}"),
                payload_json: "{}".into(),
                not_before_ms: i64::MAX,
            },
        )
        .unwrap()
    else {
        panic!("a fresh key enqueues");
    };
    let journal = OperationJournal::new(&store.kv, &limits);
    let refused = journal.cancel(&tenant_b, &queued.id).unwrap_err();
    assert_eq!(refused.reason(), "OPERATION_NOT_FOUND");
    let cancelled = journal.cancel(&tenant_a, &queued.id).unwrap();
    assert!(matches!(cancelled.state, JobState::Cancelled { .. }));
    let after = store.get_operation(&alice, &queued.id).await.unwrap();
    assert_eq!(after.unwrap()["state"]["state"], "cancelled");

    drop(store);
    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}
