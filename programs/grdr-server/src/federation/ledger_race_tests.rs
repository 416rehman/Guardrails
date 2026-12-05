// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Negative tests for the gaps between ledger calls and local state (`#598`): revocation and
//! retirement racing token issuance, ledger write failures, prune bookkeeping, replay release
//! and the per-organisation consume bound.

use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use axum::http::StatusCode;
use axum::response::IntoResponse;
use grdr_crypto::SigningKeypair;
use grdr_identity::jwt_keys::TokenKeyRing;
use grdr_identity::spiffe::AgentLifecycle;
use grdr_identity::standards_adapters::{
    ID_JAG_TYP_V06, IdJagClaims, SecurityEventKind, SetSubjectIdentifier,
    build_security_event_token,
};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{
    FencingToken, JobEnqueueOutcome, JobEnqueueRequest, JobExport, JobPort, JobRecord,
    JobStepRecord, LeaseAcquireOutcome, LeaseRecord, OrgId, SingleCtx, TenantCtx,
    TokenConsumeOutcome, TokenUseKind, TokenUseRepo,
};
use jiff::Timestamp;
use uuid::Uuid;

use crate::federation::FederationState;
use crate::federation::ledger::TokenUseLedger;
use crate::federation::mcp_access::ResourceTokenError;
use crate::routes;
use crate::store::{AppState, StorageBackend};

use super::ledger_tests::{TempDirGuard, federation_replica, setup_tenant_fixtures};
use super::tests::{send_json, test_security_config};

const CONSOLE: Option<&str> = Some("console-secret");
const AGI: &str = "agi_rep_1";
const MCP_RESOURCE: &str = "https://mcp.vendor.example/api";

#[derive(Clone, Copy, PartialEq, Eq)]
enum HookedCall {
    Consume(TokenUseKind),
    Active(TokenUseKind),
}

/// Holds one call after it has run until the test lets it go, so the test can act in the
/// window between a handler's ledger read and its final write.
struct Pause {
    call: HookedCall,
    reached: Arc<Barrier>,
    resume: Arc<Barrier>,
}

struct HookedRepo {
    inner: Arc<dyn TokenUseRepo + Send + Sync>,
    fail_revocations: AtomicBool,
    pause: Mutex<Option<Pause>>,
}

/// Serves leases only; any job call is counted and refused.
struct LeaseOnlyJobs {
    inner: Arc<dyn JobPort + Send + Sync>,
    job_calls: AtomicUsize,
}

struct Harness {
    _guard: TempDirGuard,
    state: AppState,
    fed: FederationState,
    app: axum::Router,
    repo: Arc<HookedRepo>,
    idp_ring: TokenKeyRing,
    ssf_ring: TokenKeyRing,
}

impl HookedRepo {
    fn arm(&self, call: HookedCall) -> (Arc<Barrier>, Arc<Barrier>) {
        let reached = Arc::new(Barrier::new(2));
        let resume = Arc::new(Barrier::new(2));
        *self.pause.lock().expect("pause lock") = Some(Pause {
            call,
            reached: Arc::clone(&reached),
            resume: Arc::clone(&resume),
        });
        (reached, resume)
    }

    fn hold_if_armed(&self, call: HookedCall) {
        let armed = {
            let mut slot = self.pause.lock().expect("pause lock");
            match slot.as_ref() {
                Some(pause) if pause.call == call => slot.take(),
                _ => None,
            }
        };
        if let Some(pause) = armed {
            pause.reached.wait();
            pause.resume.wait();
        }
    }

    fn refuse_revocations(&self) -> Result<(), CodedError> {
        if self.fail_revocations.load(Ordering::SeqCst) {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "injected ledger outage",
                "retry",
            ));
        }
        Ok(())
    }
}

impl TokenUseRepo for HookedRepo {
    fn consume_token_use(
        &self,
        ctx: &SingleCtx,
        kind: TokenUseKind,
        jti: &str,
        expires_at_secs: i64,
        now_secs: i64,
    ) -> Result<TokenConsumeOutcome, CodedError> {
        let res = self
            .inner
            .consume_token_use(ctx, kind, jti, expires_at_secs, now_secs);
        self.hold_if_armed(HookedCall::Consume(kind));
        res
    }

    fn release_token_use(
        &self,
        ctx: &SingleCtx,
        kind: TokenUseKind,
        jti: &str,
        expires_at_secs: i64,
    ) -> Result<bool, CodedError> {
        self.inner
            .release_token_use(ctx, kind, jti, expires_at_secs)
    }

    fn record_token_revocation(
        &self,
        ctx: &SingleCtx,
        jti: &str,
        expires_at_secs: i64,
        now_secs: i64,
    ) -> Result<(), CodedError> {
        self.refuse_revocations()?;
        self.inner
            .record_token_revocation(ctx, jti, expires_at_secs, now_secs)
    }

    fn record_token_revocations(
        &self,
        ctx: &SingleCtx,
        revocations: &[(&str, i64)],
        now_secs: i64,
    ) -> Result<(), CodedError> {
        self.refuse_revocations()?;
        self.inner
            .record_token_revocations(ctx, revocations, now_secs)
    }

    fn is_token_use_active(
        &self,
        ctx: &SingleCtx,
        kind: TokenUseKind,
        jti: &str,
        now_secs: i64,
    ) -> Result<bool, CodedError> {
        let res = self.inner.is_token_use_active(ctx, kind, jti, now_secs);
        self.hold_if_armed(HookedCall::Active(kind));
        res
    }

    fn prune_expired_token_uses(&self, now_secs: i64) -> Result<u64, CodedError> {
        self.inner.prune_expired_token_uses(now_secs)
    }
}

impl LeaseOnlyJobs {
    fn refuse<T>(&self) -> Result<T, CodedError> {
        self.job_calls.fetch_add(1, Ordering::SeqCst);
        Err(CodedError::new(
            CODE_STORE_IO,
            "pruning must not write jobs",
            "use the lease only",
        ))
    }
}

impl JobPort for LeaseOnlyJobs {
    fn enqueue(
        &self,
        _: &SingleCtx,
        _: &JobEnqueueRequest,
    ) -> Result<JobEnqueueOutcome, CodedError> {
        self.refuse()
    }

    fn claim(
        &self,
        _: &SingleCtx,
        _: &[&str],
        _: &str,
        _: i64,
        _: i64,
    ) -> Result<Option<JobRecord>, CodedError> {
        self.refuse()
    }

    fn record_step(
        &self,
        _: &SingleCtx,
        _: &str,
        _: u32,
        _: &str,
        _: FencingToken,
        _: &str,
        _: i64,
    ) -> Result<JobStepRecord, CodedError> {
        self.refuse()
    }

    fn get_step(
        &self,
        _: &TenantCtx,
        _: &str,
        _: u32,
    ) -> Result<Option<JobStepRecord>, CodedError> {
        self.refuse()
    }

    fn complete(
        &self,
        _: &SingleCtx,
        _: &str,
        _: FencingToken,
        _: i64,
    ) -> Result<JobRecord, CodedError> {
        self.refuse()
    }

    fn fail(
        &self,
        _: &SingleCtx,
        _: &str,
        _: FencingToken,
        _: &str,
        _: &str,
        _: i64,
    ) -> Result<JobRecord, CodedError> {
        self.refuse()
    }

    fn get_job(&self, _: &TenantCtx, _: &str) -> Result<Option<JobRecord>, CodedError> {
        self.refuse()
    }

    fn reschedule(
        &self,
        _: &SingleCtx,
        _: &str,
        _: FencingToken,
        _: &str,
        _: i64,
        _: i64,
    ) -> Result<(), CodedError> {
        self.refuse()
    }

    fn import_job(&self, _: &SingleCtx, _: &JobExport) -> Result<(), CodedError> {
        self.refuse()
    }

    fn raise_fence_floor(&self, _: FencingToken) -> Result<(), CodedError> {
        self.refuse()
    }

    fn acquire_lease(
        &self,
        name: &str,
        holder: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<LeaseAcquireOutcome, CodedError> {
        self.inner.acquire_lease(name, holder, now_ms, ttl_ms)
    }

    fn inspect_lease(&self, name: &str, now_ms: i64) -> Result<LeaseRecord, CodedError> {
        self.inner.inspect_lease(name, now_ms)
    }

    fn release_lease(
        &self,
        name: &str,
        holder: &str,
        fence: FencingToken,
    ) -> Result<LeaseRecord, CodedError> {
        self.inner.release_lease(name, holder, fence)
    }
}

impl Harness {
    async fn start() -> Self {
        let dir = std::env::temp_dir().join(format!("grdr-fed-race-{}", Uuid::now_v7().simple()));
        fs::create_dir_all(&dir).expect("mkdir");
        let guard = TempDirGuard(dir.clone());
        let state = AppState::init(StorageBackend::Disk(dir), false).expect("init disk");
        let repo = Arc::new(HookedRepo {
            inner: state.kv.token_use_repo(),
            fail_revocations: AtomicBool::new(false),
            pause: Mutex::new(None),
        });
        let mut fed = FederationState::try_new(
            state.clone(),
            FederationState::TEST_PUBLIC_URL.to_owned(),
            None,
        )
        .expect("federation state");
        fed.ledger = TokenUseLedger::with_ports(
            Arc::clone(&repo) as Arc<dyn TokenUseRepo + Send + Sync>,
            state.kv.jobs_port(),
            &state.limits,
        );
        let app = routes::build_console_router_with_federation(
            state.clone(),
            None,
            test_security_config(),
            fed.clone(),
        );
        let idp_ring =
            TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("idp")));
        let ssf_ring =
            TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("ssf")));
        setup_tenant_fixtures(&app, &fed, &idp_ring, &ssf_ring).await;
        Self {
            _guard: guard,
            state,
            fed,
            app,
            repo,
            idp_ring,
            ssf_ring,
        }
    }

    fn jag(&self, jti: &str, resource: &str) -> String {
        let now_sec = Timestamp::now().as_second();
        let claims = IdJagClaims {
            iss: "https://idp.example.test".into(),
            sub: "usr_alice".into(),
            aud: FederationState::TEST_PUBLIC_URL.into(),
            resource: resource.into(),
            client_id: "cli_race_test".into(),
            jti: jti.into(),
            iat: now_sec,
            exp: now_sec.saturating_add(300),
            scope: "mcp:read".into(),
            spiffe_id: Some(format!("spiffe://org-default/agi/{AGI}")),
        };
        self.idp_ring
            .sign_jwt(ID_JAG_TYP_V06, &claims)
            .expect("sign jag")
    }

    fn jag_body(&self, jti: &str, resource: &str) -> serde_json::Value {
        serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": self.jag(jti, resource),
            "resource": resource
        })
    }

    async fn access_token(&self, jti: &str, resource: &str) -> (String, String) {
        let (status, body) = send_json(
            &self.app,
            "POST",
            "/oauth2/token",
            None,
            &[],
            Some(self.jag_body(jti, resource)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        (
            body["access_token"].as_str().expect("jwt").to_owned(),
            body["jti"].as_str().expect("jti").to_owned(),
        )
    }

    async fn revoke_instance(&self) -> StatusCode {
        send_json(
            &self.app,
            "POST",
            "/grdr.api.identity.v1alpha1.IdentityService/RevokeLease",
            CONSOLE,
            &[],
            Some(serde_json::json!({ "scope": "instance", "target_id": AGI })),
        )
        .await
        .0
    }

    async fn retire_instance(&self) -> StatusCode {
        send_json(
            &self.app,
            "POST",
            "/grdr.api.identity.v1alpha1.IdentityService/RetireInstance",
            CONSOLE,
            &[],
            Some(serde_json::json!({ "agi_id": AGI })),
        )
        .await
        .0
    }

    /// Sends `body` to `path`, holds it at `call`, runs `between`, then lets it finish.
    async fn race<F, Fut>(
        &self,
        call: HookedCall,
        path: &'static str,
        token: Option<&'static str>,
        body: serde_json::Value,
        between: F,
    ) -> StatusCode
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let (reached, resume) = self.repo.arm(call);
        let app = self.app.clone();
        let request =
            tokio::spawn(
                async move { send_json(&app, "POST", path, token, &[], Some(body)).await },
            );
        tokio::task::spawn_blocking(move || reached.wait())
            .await
            .expect("reached");
        between().await;
        tokio::task::spawn_blocking(move || resume.wait())
            .await
            .expect("resume");
        request.await.expect("request task").0
    }

    fn ledger_revoked(&self, jti: &str) -> bool {
        let ctx = SingleCtx::new(OrgId::new("org-default").expect("org"));
        self.repo
            .inner
            .is_token_use_active(
                &ctx,
                TokenUseKind::RevokedJti,
                jti,
                Timestamp::now().as_second(),
            )
            .expect("ledger read")
    }

    async fn instance_lifecycle(&self) -> AgentLifecycle {
        self.fed
            .runtime
            .read()
            .await
            .tenant("org-default")
            .and_then(|tenant| tenant.instances.get(AGI))
            .map(|inst| inst.lifecycle)
            .expect("instance")
    }
}

fn exchange_body(subject: &str) -> serde_json::Value {
    serde_json::json!({
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": subject,
        "resource": FederationState::TEST_PUBLIC_URL,
        "scope": "mcp:read"
    })
}

#[tokio::test]
async fn token_exchange_refuses_a_subject_revoked_after_its_ledger_check() {
    let h = Harness::start().await;
    let (control, _) = h
        .access_token("jag-exchange-control", FederationState::TEST_PUBLIC_URL)
        .await;
    let (status, body) = send_json(
        &h.app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(exchange_body(&control)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "control exchange: {body}");

    let (subject, _) = h
        .access_token("jag-exchange-race", FederationState::TEST_PUBLIC_URL)
        .await;
    let status = h
        .race(
            HookedCall::Active(TokenUseKind::RevokedJti),
            "/oauth2/token",
            None,
            exchange_body(&subject),
            || async { assert_eq!(h.revoke_instance().await, StatusCode::OK) },
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn id_jag_grant_refuses_an_instance_retired_after_its_assertion_is_consumed() {
    let h = Harness::start().await;
    let status = h
        .race(
            HookedCall::Consume(TokenUseKind::IdJag),
            "/oauth2/token",
            None,
            h.jag_body("jag-retire-race", MCP_RESOURCE),
            || async { assert_eq!(h.retire_instance().await, StatusCode::OK) },
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(h.instance_lifecycle().await, AgentLifecycle::Retired);
}

#[tokio::test]
async fn transaction_token_refuses_a_subject_revoked_after_its_ledger_check() {
    let h = Harness::start().await;
    let (subject, _) = h.access_token("jag-txn-race", MCP_RESOURCE).await;
    let status = h
        .race(
            HookedCall::Active(TokenUseKind::RevokedJti),
            "/oauth2/transaction-token",
            CONSOLE,
            serde_json::json!({
                "subject_token": subject,
                "audience": MCP_RESOURCE,
                "purpose": "mcp:read",
                "tctx": {},
                "rctx": {}
            }),
            || async { assert_eq!(h.revoke_instance().await, StatusCode::OK) },
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_revoke_retried_after_a_ledger_failure_reaches_every_replica() {
    let h = Harness::start().await;
    let (token, jti) = h.access_token("jag-revoke-retry", MCP_RESOURCE).await;

    h.repo.fail_revocations.store(true, Ordering::SeqCst);
    assert_eq!(h.revoke_instance().await, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!h.ledger_revoked(&jti));

    h.repo.fail_revocations.store(false, Ordering::SeqCst);
    assert_eq!(h.revoke_instance().await, StatusCode::OK);
    assert!(h.ledger_revoked(&jti));

    let (replica, _) = federation_replica(&h.state);
    assert_eq!(
        replica
            .verify_resource_token(&token, &[MCP_RESOURCE.to_owned()])
            .await
            .unwrap_err(),
        ResourceTokenError::Revoked
    );
}

#[tokio::test]
async fn a_retire_retried_after_a_ledger_failure_revokes_the_instance_leases() {
    let h = Harness::start().await;
    let (_, jti) = h.access_token("jag-retire-retry", MCP_RESOURCE).await;

    h.repo.fail_revocations.store(true, Ordering::SeqCst);
    assert_eq!(h.retire_instance().await, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(h.instance_lifecycle().await, AgentLifecycle::Active);
    assert!(!h.ledger_revoked(&jti));

    h.repo.fail_revocations.store(false, Ordering::SeqCst);
    assert_eq!(h.retire_instance().await, StatusCode::OK);
    assert_eq!(h.instance_lifecycle().await, AgentLifecycle::Retired);
    assert!(h.ledger_revoked(&jti));
}

#[tokio::test]
async fn a_set_that_fails_to_apply_is_accepted_when_retransmitted() {
    let h = Harness::start().await;
    let (_, jti) = h.access_token("jag-ssf-release", MCP_RESOURCE).await;
    let now = Timestamp::now();
    let mut set_tok = build_security_event_token(
        "https://idp.example.test",
        FederationState::TEST_PUBLIC_URL,
        "set-release-1",
        SecurityEventKind::CaepSessionRevoked,
        &SetSubjectIdentifier {
            format: "iss_sub".into(),
            iss: Some("https://idp.example.test".into()),
            sub: AGI.into(),
        },
        None,
        now,
    );
    set_tok.iat = now.as_second();
    let set = h
        .ssf_ring
        .sign_jwt("secevent+jwt", &set_tok)
        .expect("sign set");
    let post = || {
        send_json(
            &h.app,
            "POST",
            "/ssf/events",
            CONSOLE,
            &[],
            Some(serde_json::json!({ "set": set })),
        )
    };

    h.repo.fail_revocations.store(true, Ordering::SeqCst);
    assert_eq!(post().await.0, StatusCode::INTERNAL_SERVER_ERROR);
    h.repo.fail_revocations.store(false, Ordering::SeqCst);
    let (status, body) = post().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(h.ledger_revoked(&jti));
    assert_eq!(post().await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn pruning_ticks_hold_only_the_lease_and_write_no_jobs() {
    let state = AppState::init(StorageBackend::Memory, false).expect("memory");
    let jobs = Arc::new(LeaseOnlyJobs {
        inner: state.kv.jobs_port(),
        job_calls: AtomicUsize::new(0),
    });
    let ledger = TokenUseLedger::with_ports(
        state.kv.token_use_repo(),
        Arc::clone(&jobs) as Arc<dyn JobPort + Send + Sync>,
        &state.limits,
    );
    let start_ms = Timestamp::now().as_millisecond();
    for tick in 0..50_i64 {
        let pruned = ledger
            .prune_expired_once(start_ms.saturating_add(tick.saturating_mul(300_000)))
            .expect("prune tick");
        assert!(pruned.is_some(), "tick {tick} did not get the lease");
    }
    assert_eq!(jobs.job_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn one_time_token_writes_are_bounded_per_organisation() {
    let state = AppState::init(StorageBackend::Memory, false).expect("memory");
    let mut limits = (*state.limits).clone();
    limits.server.federation.token_uses_per_org_per_min = 2;
    let ledger =
        TokenUseLedger::with_ports(state.kv.token_use_repo(), state.kv.jobs_port(), &limits);
    let now = Timestamp::now().as_second();
    let exp = now.saturating_add(60);
    for n in 0..2 {
        ledger
            .consume_id_jag(
                "org-bounded",
                "https://idp.example.test",
                &format!("j{n}"),
                exp,
                now,
            )
            .await
            .expect("within bound");
    }
    let refused = ledger
        .consume_id_jag("org-bounded", "https://idp.example.test", "j2", exp, now)
        .await
        .expect_err("over bound");
    assert_eq!(
        refused.into_response().status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    ledger
        .consume_id_jag("org-other", "https://idp.example.test", "j0", exp, now)
        .await
        .expect("other organisation has its own bound");
}
