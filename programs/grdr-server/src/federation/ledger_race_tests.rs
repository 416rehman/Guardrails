// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Negative tests for the gaps between ledger calls and local state (`#598`): revocation and
//! retirement racing token issuance, ledger write failures, prune bookkeeping, replay release
//! and the per-organisation consume bound.

use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::IntoResponse;
use base64::Engine as _;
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
use grdr_wire::device_request::device_id_for_key;
use jiff::Timestamp;
use uuid::Uuid;

use crate::federation::FederationState;
use crate::federation::ledger::TokenUseLedger;
use crate::federation::mcp_access::ResourceTokenError;
use crate::federation::types::FedError;
use crate::routes;
use crate::store::{AppState, StorageBackend};

use super::attestation::fixtures::{AkKey, Ca, sign_device_pop, tpm_evidence_json};
use super::attestation::{attestation_binding, workload_pop_binding};
use super::ledger_tests::{TempDirGuard, federation_replica, setup_tenant_fixtures};
use super::runtime::test_limits;
use super::tests::{dpop_header, send_json, test_security_config};

const CONSOLE: Option<&str> = Some("console-secret");
const AGI: &str = "agi_rep_1";
const MCP_RESOURCE: &str = "https://mcp.vendor.example/api";
const DEVICE_CLIENT: &str = "cli_race_device";
const WORKLOAD_ISSUER: &str = "https://token.actions.githubusercontent.com";
const HARDWARE_VENDOR: &str = "tpm2";

#[derive(Clone, Copy, PartialEq, Eq)]
enum HookedCall {
    Consume(TokenUseKind),
    Active(TokenUseKind),
    Revoke,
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

    fn record_token_revocations(
        &self,
        ctx: &SingleCtx,
        revocations: &[(TokenUseKind, &str, i64)],
    ) -> Result<(), CodedError> {
        self.refuse_revocations()?;
        let res = self.inner.record_token_revocations(ctx, revocations);
        self.hold_if_armed(HookedCall::Revoke);
        res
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

    fn cancel(&self, _: &SingleCtx, _: &str, _: i64) -> Result<JobRecord, CodedError> {
        self.refuse()
    }

    fn get_job(&self, _: &TenantCtx, _: &str) -> Result<Option<JobRecord>, CodedError> {
        self.refuse()
    }

    fn list_jobs(
        &self,
        _: &TenantCtx,
        _: Option<&str>,
        _: usize,
    ) -> Result<Vec<JobRecord>, CodedError> {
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
        crate::fleet_key::ensure_online_keys(&dir);
        let state = AppState::init(StorageBackend::Disk(dir), false).expect("init disk");
        let repo = Arc::new(HookedRepo {
            inner: state.kv.token_use_repo(),
            fail_revocations: AtomicBool::new(false),
            pause: Mutex::new(None),
        });
        let mut fed = FederationState::try_new(
            state.clone(),
            FederationState::TEST_PUBLIC_URL.to_owned(),
            test_limits(),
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
        dpop: Option<String>,
        body: serde_json::Value,
        between: F,
    ) -> StatusCode
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let (reached, resume) = self.repo.arm(call);
        let app = self.app.clone();
        let request = tokio::spawn(async move {
            let headers: Vec<(&str, &str)> = dpop
                .as_deref()
                .map(|proof| ("DPoP", proof))
                .into_iter()
                .collect();
            send_json(&app, "POST", path, token, &headers, Some(body)).await
        });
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

    async fn authorize_device(&self, user_code: &str, approve: bool) -> StatusCode {
        send_json(
            &self.app,
            "POST",
            "/oauth2/device_authorize",
            CONSOLE,
            &[],
            Some(serde_json::json!({
                "user_code": user_code,
                "os_username": "alice_local",
                "idp_subject": "alice@default.test",
                "approve": approve
            })),
        )
        .await
        .0
    }

    /// Returns an approved `(device_code, user_code)` pair.
    async fn approved_device_code(&self) -> (String, String) {
        let (status, body) = send_json(
            &self.app,
            "POST",
            "/oauth2/device_authorization",
            None,
            &[],
            Some(serde_json::json!({ "client_id": DEVICE_CLIENT, "scope": "mcp:invoke" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let device_code = body["device_code"]
            .as_str()
            .expect("device_code")
            .to_owned();
        let user_code = body["user_code"].as_str().expect("user_code").to_owned();
        assert_eq!(
            self.authorize_device(&user_code, true).await,
            StatusCode::OK
        );
        (device_code, user_code)
    }

    async fn enrolled(&self, device_id: &str) -> bool {
        self.fed
            .app
            .inner
            .read()
            .await
            .devices
            .iter()
            .any(|device| device.id == device_id)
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

fn device_token_body(device_code: &str) -> serde_json::Value {
    serde_json::json!({
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        "client_id": DEVICE_CLIENT,
        "device_code": device_code,
        "instance_agi_id": AGI
    })
}

fn token_dpop(kp: &SigningKeypair, jti: &str) -> String {
    let url = format!("{}/oauth2/token", FederationState::TEST_PUBLIC_URL);
    dpop_header(kp, "POST", &url, None, jti)
}

fn workload_enrol_body(ring: &TokenKeyRing, jti: &str, _label: &str) -> serde_json::Value {
    let now_sec = Timestamp::now().as_second();
    let id_jwt = ring
        .sign_jwt(
            "JWT",
            &serde_json::json!({
                "iss": WORKLOAD_ISSUER,
                "sub": "repo:org/app:ref:refs/heads/main",
                "aud": FederationState::TEST_PUBLIC_URL,
                "jti": jti,
                "iat": now_sec,
                "exp": now_sec.saturating_add(300),
                "repository": "org/app"
            }),
        )
        .expect("id jwt");
    let device_key = SigningKeypair::generate().expect("device key");
    let device_id = device_id_for_key(&device_key.public_key_b64());
    let pop_binding = workload_pop_binding(&id_jwt, "org-default", &device_key.public_key_b64());
    let pop_sig = sign_device_pop(&device_key, &pop_binding);
    serde_json::json!({
        "id_token_jwt": id_jwt,
        "claim": {
            "source": "git_hub_actions_oidc",
            "issuer": WORKLOAD_ISSUER,
            "subject": "repo:org/app:ref:refs/heads/main",
            "trust_domain": "org-default",
            "cluster_or_repo": "org/app",
            "workload_ref": "main",
            "digest": null,
            "expires_at": Timestamp::from_second(now_sec.saturating_add(300))
                .expect("ts")
                .to_string()
        },
        "device_id": device_id,
        "hostname": "gha-runner",
        "boot_id": "boot_gha",
        "public_key_b64": device_key.public_key_b64(),
        "device_pop_signature_b64": pop_sig
    })
}

async fn create_workload_rule(app: &axum::Router) {
    let (status, body) = send_json(
        app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/CreateEnrolmentRule",
        CONSOLE,
        &[],
        Some(serde_json::json!({
            "name": "CI",
            "kind": "workload_oidc",
            "source": "git_hub_actions_oidc",
            "issuer": WORKLOAD_ISSUER,
            "claim_matchers": [{"claim": "repository", "value": "org/app", "operator": "exact"}]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Pins the CA as the organisation's TPM root and writes a rule that accepts it.
async fn pin_hardware_root_with_rule(app: &axum::Router, ca: &Ca) {
    let (status, body) = send_json(
        app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        CONSOLE,
        &[],
        Some(serde_json::json!({
            "kind": "hardware_ca",
            "hardware_vendor": HARDWARE_VENDOR,
            "certificate_pem": ca.issuer.pem()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = send_json(
        app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/CreateEnrolmentRule",
        CONSOLE,
        &[],
        Some(serde_json::json!({
            "name": "Laptops",
            "kind": "attested_hardware",
            "hardware_vendor": HARDWARE_VENDOR
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A join request answering a challenge the server issues now.
async fn hardware_enrol_body(app: &axum::Router, ca: &Ca, _label: &str) -> serde_json::Value {
    let (status, issued) = send_json(
        app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/IssueEnrolmentChallenge",
        None,
        &[],
        Some(serde_json::json!({ "trust_domain": "org-default", "hardware_vendor": HARDWARE_VENDOR })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let challenge = issued["challenge"].as_str().expect("challenge").to_owned();
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&challenge)
        .expect("challenge b64");
    let device_key = SigningKeypair::generate().expect("device key");
    let device_id = device_id_for_key(&device_key.public_key_b64());
    let ak = ca.tpm_ak(AkKey::Ecdsa, None);
    let binding = attestation_binding(
        raw.get(..16).expect("nonce"),
        "org-default",
        HARDWARE_VENDOR,
        &device_key.public_key_b64(),
    );
    let evidence = tpm_evidence_json(&AkKey::Ecdsa, &ak, &binding);
    let pop_sig = sign_device_pop(&device_key, &binding);
    serde_json::json!({
        "trust_domain": "org-default",
        "device_id": device_id,
        "hostname": "hw-box",
        "boot_id": "boot_hw",
        "hardware_vendor": HARDWARE_VENDOR,
        "public_key_b64": device_key.public_key_b64(),
        "device_pop_signature_b64": pop_sig,
        "challenge": challenge,
        "attestation_evidence": evidence
    })
}

async fn register_anchor(h: &Harness, anchor: serde_json::Value) {
    let (status, body) = send_json(
        &h.app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        CONSOLE,
        &[],
        Some(anchor),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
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
            None,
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
async fn device_code_grant_refuses_an_instance_retired_after_its_proof_is_consumed() {
    let h = Harness::start().await;
    let dpop_kp = SigningKeypair::generate().expect("dpop");
    let (control, _) = h.approved_device_code().await;
    let proof = token_dpop(&dpop_kp, "dpop-device-control");
    let (status, body) = send_json(
        &h.app,
        "POST",
        "/oauth2/token",
        None,
        &[("DPoP", &proof)],
        Some(device_token_body(&control)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "control grant: {body}");

    let (device_code, _) = h.approved_device_code().await;
    let status = h
        .race(
            HookedCall::Consume(TokenUseKind::DpopProof),
            "/oauth2/token",
            None,
            Some(token_dpop(&dpop_kp, "dpop-device-retire")),
            device_token_body(&device_code),
            || async { assert_eq!(h.retire_instance().await, StatusCode::OK) },
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn device_code_grant_refuses_a_code_denied_after_its_proof_is_consumed() {
    let h = Harness::start().await;
    let dpop_kp = SigningKeypair::generate().expect("dpop");
    let (device_code, user_code) = h.approved_device_code().await;
    let status = h
        .race(
            HookedCall::Consume(TokenUseKind::DpopProof),
            "/oauth2/token",
            None,
            Some(token_dpop(&dpop_kp, "dpop-device-deny")),
            device_token_body(&device_code),
            || async {
                assert_eq!(
                    h.authorize_device(&user_code, false).await,
                    StatusCode::FORBIDDEN
                );
            },
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn workload_enrolment_refuses_an_anchor_removed_after_its_token_is_consumed() {
    let h = Harness::start().await;
    let oidc_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("oidc")));
    register_anchor(
        &h,
        serde_json::json!({
            "kind": "workload_oidc",
            "jwk": oidc_ring.active_jwk(),
            "issuer_url": WORKLOAD_ISSUER
        }),
    )
    .await;
    create_workload_rule(&h.app).await;
    let path = "/grdr.api.connect.v1alpha1.ConnectService/EnrolWorkloadOidc";
    let (status, body) = send_json(
        &h.app,
        "POST",
        path,
        None,
        &[],
        Some(workload_enrol_body(
            &oidc_ring,
            "oidc-control",
            "dev_wl_control",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "control enrolment: {body}");

    let race_body = workload_enrol_body(&oidc_ring, "oidc-race", "dev_wl_race");
    let race_device_id = race_body["device_id"]
        .as_str()
        .expect("device_id")
        .to_owned();
    let status = h
        .race(
            HookedCall::Consume(TokenUseKind::WorkloadOidcEnrol),
            path,
            None,
            None,
            race_body,
            || async {
                let (status, _) = send_json(
                    &h.app,
                    "POST",
                    "/grdr.api.identity.v1alpha1.IdentityService/RemoveTrustAnchor",
                    CONSOLE,
                    &[],
                    Some(serde_json::json!({ "issuer_url": WORKLOAD_ISSUER })),
                )
                .await;
                assert_eq!(status, StatusCode::OK);
            },
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!h.enrolled(&race_device_id).await);
}

#[tokio::test]
async fn hardware_enrolment_refuses_a_root_unpinned_after_its_challenge_is_consumed() {
    let h = Harness::start().await;
    let ca = Ca::new("TPM root");
    pin_hardware_root_with_rule(&h.app, &ca).await;
    let path = "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware";
    let (status, body) = send_json(
        &h.app,
        "POST",
        path,
        None,
        &[],
        Some(hardware_enrol_body(&h.app, &ca, "dev_hw_control").await),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "control enrolment: {body}");

    // No API unpins a hardware root, so the test edits the runtime directly.
    let race_body = hardware_enrol_body(&h.app, &ca, "dev_hw_race").await;
    let race_device_id = race_body["device_id"]
        .as_str()
        .expect("device_id")
        .to_owned();
    let status = h
        .race(
            HookedCall::Consume(TokenUseKind::HardwareNonce),
            path,
            None,
            None,
            race_body,
            || async {
                h.fed
                    .runtime
                    .write()
                    .await
                    .tenant_mut("org-default")
                    .trusted_hardware_roots
                    .remove(HARDWARE_VENDOR);
            },
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!h.enrolled(&race_device_id).await);
}

#[tokio::test]
async fn hardware_enrolment_fails_closed_when_tenant_disappears_during_ledger_wait() {
    let h = Harness::start().await;
    let ca = Ca::new("TPM root");
    pin_hardware_root_with_rule(&h.app, &ca).await;
    let path = "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware";
    let race_body = hardware_enrol_body(&h.app, &ca, "dev_hw_vanished_tenant").await;
    let race_device_id = race_body["device_id"]
        .as_str()
        .expect("device_id")
        .to_owned();
    let status = h
        .race(
            HookedCall::Consume(TokenUseKind::HardwareNonce),
            path,
            None,
            None,
            race_body,
            || async {
                h.fed.runtime.write().await.tenants.remove("org-default");
            },
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!h.enrolled(&race_device_id).await);
}

#[tokio::test]
async fn hardware_enrolment_writes_shared_credential_checks_proof_first_and_is_retirable() {
    let h = Harness::start().await;
    let ca = Ca::new("TPM root");
    pin_hardware_root_with_rule(&h.app, &ca).await;
    let path = "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware";
    let enrol_body = hardware_enrol_body(&h.app, &ca, "dev_hw_unified").await;
    let dev_id = enrol_body["device_id"]
        .as_str()
        .expect("device_id")
        .to_owned();
    let (status, body) = send_json(&h.app, "POST", path, None, &[], Some(enrol_body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        h.state
            .is_device_enrolled_in("org-default", &dev_id)
            .expect("enrolled")
    );

    // Invalid attestation against an existing device fails proof check (403), not conflict (412).
    let wrong_ca = Ca::new("Wrong TPM root");
    let mut bad_body = hardware_enrol_body(&h.app, &wrong_ca, "dev_hw_unified").await;
    bad_body["device_id"] = enrol_body["device_id"].clone();
    bad_body["public_key_b64"] = enrol_body["public_key_b64"].clone();
    let (bad_status, _) = send_json(&h.app, "POST", path, None, &[], Some(bad_body)).await;
    assert_eq!(bad_status, StatusCode::FORBIDDEN);

    // Assurance stays Protected from CredentialIssuer even if Device.install_profile is mutated.
    {
        let mut guard = h.state.inner.write().await;
        guard
            .devices
            .iter_mut()
            .find(|d| d.id == dev_id)
            .expect("device")
            .install_profile = grdr_model::InstallProfile::User;
        let assurance = h
            .state
            .measured_device_assurance(&guard, "org-default")
            .expect("assurance");
        assert_eq!(
            assurance[&dev_id].profile,
            grdr_model::InstallProfile::Protected
        );
    }

    // Rule-enrolled devices are retirable through the shared path and then fail binding checks.
    let retired = h
        .state
        .retire_devices(
            "org-default",
            std::slice::from_ref(&dev_id),
            &crate::store::device_retirement::Retirer::SilenceSweep,
        )
        .await
        .expect("retire");
    assert_eq!(retired, vec![dev_id.clone()]);
    assert!(
        !h.state
            .is_device_enrolled_in("org-default", &dev_id)
            .expect("enrolled")
    );
}

#[tokio::test]
async fn a_ledger_failure_answers_without_the_store_error_text() {
    let h = Harness::start().await;
    h.access_token("jag-ledger-error", MCP_RESOURCE).await;
    h.repo.fail_revocations.store(true, Ordering::SeqCst);
    let (status, body) = send_json(
        &h.app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RevokeLease",
        CONSOLE,
        &[],
        Some(serde_json::json!({ "scope": "instance", "target_id": AGI })),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let text = body.to_string();
    assert!(!text.contains("injected ledger outage"), "{text}");
    assert!(text.contains("token use ledger is unavailable"), "{text}");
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
async fn one_time_token_writes_are_bounded_per_client_and_per_organisation() {
    let state = AppState::init(StorageBackend::Memory, false).expect("memory");
    let mut limits = (*state.limits).clone();
    limits.server.federation.token_uses_per_principal_per_min = 2;
    limits.server.federation.token_uses_per_org_per_min = 3;
    let ledger =
        TokenUseLedger::with_ports(state.kv.token_use_repo(), state.kv.jobs_port(), &limits);
    let now = Timestamp::now().as_second();
    let exp = now.saturating_add(60);
    let iss = "https://idp.example.test";
    let consume = |org: &'static str, principal: &'static str, jti: &'static str| {
        ledger.consume_id_jag(org, principal, iss, jti, exp, now)
    };
    let status = |res: Result<(), FedError>| res.expect_err("over bound").into_response().status();

    for jti in ["n0", "n1"] {
        consume("org-bounded", "agi_noisy", jti)
            .await
            .expect("within the client bound");
    }
    // The noisy client is refused on its own bucket and leaves the organisation's allowance.
    assert_eq!(
        status(consume("org-bounded", "agi_noisy", "n2").await),
        StatusCode::TOO_MANY_REQUESTS
    );
    consume("org-bounded", "agi_quiet", "q0")
        .await
        .expect("another client in the organisation keeps its share");
    assert_eq!(
        status(consume("org-bounded", "agi_quiet", "q1").await),
        StatusCode::TOO_MANY_REQUESTS
    );
    consume("org-other", "agi_noisy", "n0")
        .await
        .expect("other organisation has its own bound");
}

#[tokio::test]
async fn id_jag_grant_refuses_an_idp_key_removed_after_its_assertion_is_consumed() {
    let h = Harness::start().await;
    let status = h
        .race(
            HookedCall::Consume(TokenUseKind::IdJag),
            "/oauth2/token",
            None,
            None,
            h.jag_body("jag-idp-key-race", MCP_RESOURCE),
            || async {
                h.fed
                    .runtime
                    .write()
                    .await
                    .tenant_mut("org-default")
                    .trusted_idp_keys_by_issuer
                    .remove("https://idp.example.test");
            },
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn id_jag_grant_refuses_a_spiffe_domain_removed_after_its_assertion_is_consumed() {
    let h = Harness::start().await;
    let status = h
        .race(
            HookedCall::Consume(TokenUseKind::IdJag),
            "/oauth2/token",
            None,
            None,
            h.jag_body("jag-spiffe-dom-race", MCP_RESOURCE),
            || async {
                h.fed
                    .runtime
                    .write()
                    .await
                    .tenant_mut("org-default")
                    .trusted_spiffe_domains
                    .remove("org-default");
            },
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ssf_event_refuses_a_transmitter_key_removed_after_its_set_is_consumed() {
    let h = Harness::start().await;
    let (_, jti) = h.access_token("jag-ssf-key-race", MCP_RESOURCE).await;
    let now = Timestamp::now();
    let mut set_tok = build_security_event_token(
        "https://idp.example.test",
        FederationState::TEST_PUBLIC_URL,
        "set-key-race-1",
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
    let removed_keys = Arc::new(Mutex::new(None));
    let keys_slot = Arc::clone(&removed_keys);
    let status = h
        .race(
            HookedCall::Consume(TokenUseKind::SsfEvent),
            "/ssf/events",
            CONSOLE,
            None,
            serde_json::json!({ "set": set }),
            || async {
                let keys = h
                    .fed
                    .runtime
                    .write()
                    .await
                    .tenant_mut("org-default")
                    .trusted_ssf_keys_by_issuer
                    .remove("https://idp.example.test");
                *keys_slot.lock().expect("keys slot") = keys;
            },
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!h.ledger_revoked(&jti));

    // Re-adding the key allows retransmission because the failed apply released the SET jti.
    let saved = removed_keys
        .lock()
        .expect("keys slot")
        .take()
        .expect("removed keys");
    h.fed
        .runtime
        .write()
        .await
        .tenant_mut("org-default")
        .trusted_ssf_keys_by_issuer
        .insert("https://idp.example.test".into(), saved);
    let (retry_status, _) = send_json(
        &h.app,
        "POST",
        "/ssf/events",
        CONSOLE,
        &[],
        Some(serde_json::json!({ "set": set })),
    )
    .await;
    assert_eq!(retry_status, StatusCode::OK);
    assert!(h.ledger_revoked(&jti));
}

#[tokio::test]
async fn hardware_enrolment_rate_limit_keys_on_the_caller_not_the_device_id() {
    let dir = std::env::temp_dir().join(format!("grdr-fed-hw-rate-{}", Uuid::now_v7().simple()));
    fs::create_dir_all(&dir).expect("mkdir");
    let _guard = TempDirGuard(dir.clone());
    crate::fleet_key::ensure_online_keys(&dir);
    let state = AppState::init(StorageBackend::Disk(dir), false).expect("init disk");
    let mut limits = (*state.limits).clone();
    limits.server.federation.token_uses_per_principal_per_min = 2;
    limits.server.federation.token_uses_per_org_per_min = 10;
    let mut fed = FederationState::try_new(
        state.clone(),
        FederationState::TEST_PUBLIC_URL.to_owned(),
        test_limits(),
    )
    .expect("federation state");
    fed.ledger =
        TokenUseLedger::with_ports(state.kv.token_use_repo(), state.kv.jobs_port(), &limits);
    let app = routes::build_console_router_with_federation(
        state,
        None,
        test_security_config(),
        fed.clone(),
    );
    let ca = Ca::new("TPM root");
    pin_hardware_root_with_rule(&app, &ca).await;

    let path = "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware";
    for dev_id in ["dev-rot-1", "dev-rot-2"] {
        let (st, body) = send_json(
            &app,
            "POST",
            path,
            None,
            &[],
            Some(hardware_enrol_body(&app, &ca, dev_id).await),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
    }
    // Rotating device_id from the same address still hits that address's bound.
    let (limited_st, _) = send_json(
        &app,
        "POST",
        path,
        None,
        &[],
        Some(hardware_enrol_body(&app, &ca, "dev-rot-3").await),
    )
    .await;
    assert_eq!(limited_st, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn revocation_does_not_hold_runtime_lock_across_ledger_write() {
    let h = Harness::start().await;
    let (token, _) = h.access_token("jag-lock-free-revoke", MCP_RESOURCE).await;
    let (reached, resume) = h.repo.arm(HookedCall::Revoke);
    let app = h.app.clone();
    let revoke_task = tokio::spawn(async move {
        send_json(
            &app,
            "POST",
            "/grdr.api.identity.v1alpha1.IdentityService/RevokeLease",
            CONSOLE,
            &[],
            Some(serde_json::json!({ "scope": "instance", "target_id": AGI })),
        )
        .await
    });
    tokio::task::spawn_blocking(move || reached.wait())
        .await
        .expect("reached");

    // While RevokeLease is stalled in the DB write, runtime reads and writes do not stall.
    let read_guard = tokio::time::timeout(Duration::from_secs(2), h.fed.runtime.read())
        .await
        .expect("runtime read must not wait for ledger revoke");
    drop(read_guard);
    let write_guard = tokio::time::timeout(Duration::from_secs(2), h.fed.runtime.write())
        .await
        .expect("runtime write must not wait for ledger revoke");
    drop(write_guard);
    let verified = tokio::time::timeout(
        Duration::from_secs(2),
        h.fed
            .verify_resource_token(&token, &[MCP_RESOURCE.to_owned()]),
    )
    .await
    .expect("verify_resource_token must not wait for ledger revoke");
    assert!(verified.is_err());

    tokio::task::spawn_blocking(move || resume.wait())
        .await
        .expect("resume");
    let (revoke_st, _) = revoke_task.await.expect("revoke task");
    assert_eq!(revoke_st, StatusCode::OK);
}

#[tokio::test]
async fn token_exchange_validates_actor_token_instance_sponsor_and_spiffe() {
    let h = Harness::start().await;
    let register = |agi_id: &str, sponsor_id: &str| {
        let app = h.app.clone();
        let agi = agi_id.to_owned();
        let sponsor = sponsor_id.to_owned();
        async move {
            let (st, body) = send_json(
                &app,
                "POST",
                "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
                CONSOLE,
                &[],
                Some(serde_json::json!({
                    "local_agi_id": agi,
                    "org_id": "org-default",
                    "aid_id": "aid_actor",
                    "sponsor_id": sponsor
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{body}");
        }
    };

    register("agi_actor_ok", "usr_alice").await;
    register("agi_actor_retire", "usr_alice").await;
    register("agi_actor_race", "usr_alice").await;
    let (scim_add, actor_user) = send_json(
        &h.app,
        "POST",
        "/scim/v2/Users",
        CONSOLE,
        &[],
        Some(serde_json::json!({
            "externalId": "usr_actor_scim",
            "userName": "actor-scim@default.test",
            "displayName": "Actor Scim"
        })),
    )
    .await;
    assert_eq!(scim_add, StatusCode::CREATED);
    let actor_user_path = format!(
        "/scim/v2/Users/{}",
        actor_user["id"].as_str().expect("actor user id")
    );
    register("agi_actor_scim", "usr_actor_scim").await;

    let mint_for = |jti: &str, agi_id: &str, sponsor_id: &str| {
        let now_sec = Timestamp::now().as_second();
        let claims = IdJagClaims {
            iss: "https://idp.example.test".into(),
            sub: sponsor_id.to_owned(),
            aud: FederationState::TEST_PUBLIC_URL.into(),
            resource: FederationState::TEST_PUBLIC_URL.into(),
            client_id: "cli_actor_test".into(),
            jti: jti.to_owned(),
            iat: now_sec,
            exp: now_sec.saturating_add(300),
            scope: "mcp:read".into(),
            spiffe_id: Some(format!("spiffe://org-default/agi/{agi_id}")),
        };
        let jag = h
            .idp_ring
            .sign_jwt(ID_JAG_TYP_V06, &claims)
            .expect("sign jag");
        let app = h.app.clone();
        async move {
            let (st, body) = send_json(
                &app,
                "POST",
                "/oauth2/token",
                None,
                &[],
                Some(serde_json::json!({
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": jag,
                    "resource": FederationState::TEST_PUBLIC_URL
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{body}");
            body["access_token"].as_str().expect("jwt").to_owned()
        }
    };

    let (subject, _) = h
        .access_token("jag-subj-actor", FederationState::TEST_PUBLIC_URL)
        .await;
    let actor_ok = mint_for("jag-act-ok", "agi_actor_ok", "usr_alice").await;
    let actor_retire = mint_for("jag-act-retire", "agi_actor_retire", "usr_alice").await;
    let actor_scim = mint_for("jag-act-scim", "agi_actor_scim", "usr_actor_scim").await;
    let actor_race = mint_for("jag-act-race", "agi_actor_race", "usr_alice").await;

    let exchange_with_actor = |actor_tok: &str| {
        serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": subject,
            "actor_token": actor_tok,
            "resource": FederationState::TEST_PUBLIC_URL,
            "scope": "mcp:read"
        })
    };

    // Active actor instance with active sponsor and trusted SPIFFE domain succeeds.
    let (ok_st, ok_body) = send_json(
        &h.app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(exchange_with_actor(&actor_ok)),
    )
    .await;
    assert_eq!(ok_st, StatusCode::OK, "{ok_body}");

    // Retired actor instance is refused.
    let (ret_st, _) = send_json(
        &h.app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RetireInstance",
        CONSOLE,
        &[],
        Some(serde_json::json!({ "agi_id": "agi_actor_retire" })),
    )
    .await;
    assert_eq!(ret_st, StatusCode::OK);
    let (ex_ret_st, _) = send_json(
        &h.app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(exchange_with_actor(&actor_retire)),
    )
    .await;
    assert_eq!(ex_ret_st, StatusCode::FORBIDDEN);

    // Orphaned actor instance after SCIM sponsor deletion is refused.
    let (scim_del_st, _) = send_json(&h.app, "DELETE", &actor_user_path, CONSOLE, &[], None).await;
    assert_eq!(scim_del_st, StatusCode::NO_CONTENT);
    let (ex_scim_st, _) = send_json(
        &h.app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(exchange_with_actor(&actor_scim)),
    )
    .await;
    assert_eq!(ex_scim_st, StatusCode::FORBIDDEN);

    // Actor instance from a mismatched/untrusted SPIFFE domain is refused.
    let (reg_acme, _) = send_json(
        &h.app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        Some("acme-admin"),
        &[],
        Some(serde_json::json!({
            "local_agi_id": "agi_acme_actor",
            "org_id": "org-acme",
            "sponsor_id": "usr_acme"
        })),
    )
    .await;
    assert_eq!(reg_acme, StatusCode::OK);
    let acme_actor_jwt = {
        let now_sec = Timestamp::now().as_second();
        let rt = h.fed.runtime.read().await;
        let claims = grdr_identity::token_exchange::GrdrAccessClaims {
            iss: FederationState::TEST_PUBLIC_URL.into(),
            sub: "usr_acme".into(),
            aud: FederationState::TEST_PUBLIC_URL.into(),
            iat: now_sec,
            exp: now_sec.saturating_add(300),
            jti: "jti_acme_actor".into(),
            client_id: "cli_acme".into(),
            scope: "mcp:read".into(),
            agi_id: "agi_acme_actor".into(),
            spiffe_id: "spiffe://org-acme/agi/agi_acme_actor".into(),
            session_id: "ses_acme_actor".into(),
            device_id: None,
            sponsor_id: "usr_acme".into(),
            act: None,
            cnf: None,
        };
        rt.key_ring.sign_jwt("at+jwt", &claims).expect("sign")
    };
    let (ex_acme_st, _) = send_json(
        &h.app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(exchange_with_actor(&acme_actor_jwt)),
    )
    .await;
    assert_eq!(ex_acme_st, StatusCode::FORBIDDEN);

    // Actor instance retired during ledger check fails before signing.
    let race_status = h
        .race(
            HookedCall::Active(TokenUseKind::RevokedJti),
            "/oauth2/token",
            None,
            None,
            exchange_with_actor(&actor_race),
            || async {
                let (st, _) = send_json(
                    &h.app,
                    "POST",
                    "/grdr.api.identity.v1alpha1.IdentityService/RetireInstance",
                    CONSOLE,
                    &[],
                    Some(serde_json::json!({ "agi_id": "agi_actor_race" })),
                )
                .await;
                assert_eq!(st, StatusCode::OK);
            },
        )
        .await;
    assert_eq!(race_status, StatusCode::FORBIDDEN);
}
