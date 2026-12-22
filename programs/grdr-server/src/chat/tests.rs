// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use grdr_crypto::{encode_lower_hex, hmac_sha256};
use grdr_integrations::manifest::SecretRef;
use grdr_model::{
    ActionClass, ApprovalGrade, ApprovalRequest, ApprovalState, Device, GrantScope, InstallProfile,
};
use jiff::Timestamp;
use tower::ServiceExt as _;

use super::{ChatCallbackSpec, parse_callbacks, parse_callbacks_for_org};
use crate::auth::ServerSecurityConfig;
use crate::routes;
use crate::store::organisation_tests::FIXTURE_ID;
use crate::store::outbox::OutboxWorker;
use crate::store::outbox::bootstrap::resolve_org_id;
use crate::store::{AppState, DeviceOwner, StorageBackend};

const SIGNING_SECRET: &str = "chat-signing-secret-0123456789";
const RULE_ID: &str = "essentials.credential-stores";
const OWNER: &str = "dana@acme.example";
const APPROVER: &str = "alice@acme.example";

fn spec() -> ChatCallbackSpec {
    ChatCallbackSpec {
        organisation_id: FIXTURE_ID.to_owned(),
        instance_id: "slack-1".to_owned(),
        signing_secret: SecretRef {
            key: "chat-key".to_owned(),
            store: "keystore".to_owned(),
        },
        chat_users: BTreeMap::from([
            ("U02ALICE".to_owned(), APPROVER.to_owned()),
            ("U01DANA".to_owned(), OWNER.to_owned()),
        ]),
    }
}

fn device(id: &str, user_id: Option<&str>) -> Device {
    Device {
        id: id.to_owned(),
        hostname: format!("{id}.acme.example"),
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        install_profile: InstallProfile::Protected,
        daemon_version: "0.1.0".to_owned(),
        online: true,
        hook_effective: true,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        user_id: user_id.map(ToOwned::to_owned),
        user_display: None,
        last_seen: Timestamp::now(),
        public_key: None,
        last_refusal: None,
    }
}

fn approval(id: &str, device_id: &str) -> ApprovalRequest {
    ApprovalRequest {
        organisation: None,
        requested_by: Some(OWNER.to_owned()),
        id: id.to_owned(),
        receipt_id: format!("rcpt-{id}"),
        session_id: "sess-1".to_owned(),
        device_id: device_id.to_owned(),
        device_name: "laptop".to_owned(),
        agent_name: "agent".to_owned(),
        action_class: ActionClass::Exec,
        target: "cat ~/.aws/credentials".to_owned(),
        rule_id: RULE_ID.to_owned(),
        rule_title: "Reading credential stores".to_owned(),
        required_grade: ApprovalGrade::G0,
        reason: "Needs a person".to_owned(),
        requested_at: Timestamp::now(),
        state: ApprovalState::Pending {
            expires_at: Timestamp::from_second(Timestamp::now().as_second() + 600).expect("time"),
        },
    }
}

/// A server whose credential-store rule has the given minimum grade and approver.
async fn state_with_rule(grade: &str, approver: &str) -> AppState {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = resolve_org_id(FIXTURE_ID).expect("org");
    worker
        .set_org_secret(&org, "chat-key", SIGNING_SECRET.to_owned())
        .expect("secret");
    state.chat.load(vec![spec()]).expect("load");
    let mut guard = state.inner.write().await;
    for pack in &mut guard.packs {
        for rule in pack.rules.iter_mut().filter(|r| r.id == RULE_ID) {
            if let Some(cedar) = rule.cedar.as_mut() {
                *cedar = cedar
                    .replace("@approver(\"self\")", &format!("@approver(\"{approver}\")"))
                    .replace("@min_grade(\"G1\")", &format!("@min_grade(\"{grade}\")"));
            }
            rule.min_grade = if grade == "G0" {
                ApprovalGrade::G0
            } else {
                ApprovalGrade::G1
            };
        }
    }
    guard.devices.push(device("dev-owned", None));
    guard.devices.push(device("dev-orphan", None));
    guard.device_owners.insert(
        "dev-owned".to_owned(),
        DeviceOwner {
            user_id: OWNER.to_owned(),
            bound_at: Timestamp::from_second(Timestamp::now().as_second() - 3_600).expect("time"),
        },
    );
    guard
        .approvals
        .insert(0, approval("apr_owned", "dev-owned"));
    guard
        .approvals
        .insert(0, approval("apr_orphan", "dev-orphan"));
    drop(guard);
    state
}

/// What Slack posts when someone presses a button: a form with one `payload` field of JSON.
fn slack_press(user: &str, approval_id: &str) -> String {
    let payload = serde_json::json!({
        "type": "block_actions",
        "user": {"id": user, "username": "someone", "team_id": "T01"},
        "container": {"type": "message"},
        "actions": [{
            "action_id": "grdr_g0_approve",
            "block_id": "b1",
            "type": "button",
            "value": format!("approve:{approval_id}:{OWNER}"),
        }],
    })
    .to_string();
    let encoded: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("payload", &payload)
        .finish();
    encoded
}

fn signature(ts: i64, body: &str) -> String {
    let mac = hmac_sha256(
        SIGNING_SECRET.as_bytes(),
        format!("v0:{ts}:{body}").as_bytes(),
    );
    format!("v0={}", encode_lower_hex(&mac))
}

async fn press(state: &AppState, ts: i64, signature: &str, body: &str) -> StatusCode {
    routes::build_router(state.clone(), None)
        .oneshot(
            Request::post("/v1/adapters/chat/slack-1/callback")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("x-slack-request-timestamp", ts.to_string())
                .header("x-slack-signature", signature)
                .body(Body::from(body.to_owned()))
                .expect("request"),
        )
        .await
        .expect("response")
        .status()
}

async fn signed_press(state: &AppState, user: &str, approval_id: &str) -> StatusCode {
    let now = Timestamp::now().as_second();
    let body = slack_press(user, approval_id);
    press(state, now, &signature(now, &body), &body).await
}

async fn state_of(state: &AppState, id: &str) -> ApprovalState {
    state
        .inner
        .read()
        .await
        .approvals
        .iter()
        .find(|a| a.id == id)
        .map(|a| a.state.clone())
        .expect("approval")
}

#[tokio::test]
async fn a_slack_button_press_by_another_person_approves_a_g0_rule_that_is_not_self_approved() {
    let state = state_with_rule("G0", "admin").await;
    assert_eq!(
        signed_press(&state, "U02ALICE", "apr_owned").await,
        StatusCode::OK
    );
    match state_of(&state, "apr_owned").await {
        ApprovalState::Approved { scope, note, .. } => {
            assert_eq!(scope, GrantScope::Once);
            assert!(note.contains("chat"));
        }
        other => panic!("expected an approval, found {other:?}"),
    }
    assert_ne!(
        signed_press(&state, "U02ALICE", "apr_owned").await,
        StatusCode::OK,
        "the same press cannot approve twice"
    );
}

#[tokio::test]
async fn a_person_cannot_approve_what_their_own_devices_asked_for() {
    let state = state_with_rule("G0", "admin").await;
    assert_eq!(
        signed_press(&state, "U01DANA", "apr_owned").await,
        StatusCode::FORBIDDEN,
        "the owner of the device is the author, whatever chat account they use"
    );
    assert!(matches!(
        state_of(&state, "apr_owned").await,
        ApprovalState::Pending { .. }
    ));
}

#[tokio::test]
async fn a_request_from_a_device_with_no_owner_cannot_be_approved_from_chat() {
    let state = state_with_rule("G0", "admin").await;
    assert_eq!(
        signed_press(&state, "U02ALICE", "apr_orphan").await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn rules_that_name_the_user_as_approver_or_need_more_than_g0_stay_in_the_console() {
    let self_approved = state_with_rule("G0", "self").await;
    assert_eq!(
        signed_press(&self_approved, "U02ALICE", "apr_owned").await,
        StatusCode::FORBIDDEN,
        "an @approver(self) rule cannot be decided from chat"
    );
    let above_g0 = state_with_rule("G1", "admin").await;
    assert_eq!(
        signed_press(&above_g0, "U02ALICE", "apr_owned").await,
        StatusCode::FORBIDDEN
    );
    assert!(matches!(
        state_of(&self_approved, "apr_owned").await,
        ApprovalState::Pending { .. }
    ));
}

#[tokio::test]
async fn presses_that_are_not_genuine_approve_nothing() {
    let state = state_with_rule("G0", "admin").await;
    let now = Timestamp::now().as_second();
    let body = slack_press("U02ALICE", "apr_owned");
    assert_eq!(
        press(&state, now, "v0=00", &body).await,
        StatusCode::FORBIDDEN
    );

    let stranger = slack_press("U99STRANGER", "apr_owned");
    assert_eq!(
        press(&state, now, &signature(now, &stranger), &stranger).await,
        StatusCode::FORBIDDEN
    );

    let stale = now - 3_600;
    assert_eq!(
        press(&state, stale, &signature(stale, &body), &body).await,
        StatusCode::FORBIDDEN
    );

    let teams_shape = serde_json::json!({
        "from": {"id": "U02ALICE"},
        "alert_id": "apr_owned",
    })
    .to_string();
    assert_eq!(
        press(&state, now, &signature(now, &teams_shape), &teams_shape).await,
        StatusCode::FORBIDDEN,
        "only Slack-shaped callbacks are read"
    );
    assert!(matches!(
        state_of(&state, "apr_owned").await,
        ApprovalState::Pending { .. }
    ));
}

#[test]
fn the_callbacks_file_accepts_only_the_console_tenant_and_unique_ids() {
    let good = serde_json::to_string(&vec![spec()]).expect("json");
    assert_eq!(parse_callbacks(&good, FIXTURE_ID).expect("parse").len(), 1);
    assert!(
        parse_callbacks(
            &serde_json::to_string(&vec![spec(), spec()]).expect("json"),
            FIXTURE_ID,
        )
        .is_err()
    );
    let mut other = spec();
    other.organisation_id = "org-other".to_owned();
    assert!(
        parse_callbacks(
            &serde_json::to_string(&vec![other]).expect("json"),
            FIXTURE_ID,
        )
        .is_err()
    );
}

#[test]
fn a_callback_id_declared_for_two_organisations_is_refused_for_both() {
    let mut other = spec();
    other.organisation_id = "org_other".to_owned();
    let text = serde_json::to_string(&vec![spec(), other]).expect("json");
    assert!(parse_callbacks_for_org(&text, FIXTURE_ID).is_err());
    assert!(parse_callbacks_for_org(&text, "org_other").is_err());
}

#[tokio::test]
async fn a_caller_cannot_tell_whether_an_approval_is_pending_without_the_vendor_key() {
    let state = state_with_rule("G0", "admin").await;
    let now = Timestamp::now().as_second();
    let pending = slack_press("U02ALICE", "apr_owned");
    let missing = slack_press("U02ALICE", "apr_does_not_exist");
    assert_eq!(
        press(&state, now, "v0=00", &pending).await,
        press(&state, now, "v0=00", &missing).await,
        "an unsigned press gets the same answer whatever it names"
    );
    assert_eq!(
        signed_press(&state, "U02ALICE", "apr_does_not_exist").await,
        StatusCode::FORBIDDEN,
        "so does a signed press for an approval that is not pending"
    );
}

#[tokio::test]
async fn an_owner_bound_after_the_ask_cannot_be_used_to_decide_it() {
    let state = state_with_rule("G0", "admin").await;
    {
        let mut guard = state.inner.write().await;
        let owner = guard.device_owners.get_mut("dev-owned").expect("owner");
        owner.bound_at = Timestamp::from_second(Timestamp::now().as_second() + 60).expect("time");
    }
    assert_eq!(
        signed_press(&state, "U02ALICE", "apr_owned").await,
        StatusCode::FORBIDDEN
    );
}

/// The whole path: an administrator admits the device for a person, the device reports a
/// different user in its own check-in, an agent on it asks, and a different person approves
/// the ask from a Slack-shaped callback.
#[tokio::test]
async fn an_enrolled_devices_ask_is_approved_from_slack_by_someone_other_than_its_owner() {
    use grdr_model::{
        BatchEventsInput, CreateDeploymentKeyRequest, DecisionReceipt, DeviceCheckinRequest, Mode,
        SigningKeypairExt as _, TrustedKeyInfo, Verdict,
    };

    let dir = std::env::temp_dir().join(format!("grdr-chat-e2e-{}", uuid::Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    crate::fleet_key::ensure_online_keys(&dir);
    let state = AppState::init(StorageBackend::Disk(dir), false).expect("state");
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    let org = resolve_org_id(FIXTURE_ID).expect("org");
    worker
        .set_org_secret(&org, "chat-key", SIGNING_SECRET.to_owned())
        .expect("secret");
    state.chat.load(vec![spec()]).expect("load");
    {
        let mut guard = state.inner.write().await;
        for pack in &mut guard.packs {
            for rule in pack.rules.iter_mut().filter(|r| r.id == RULE_ID) {
                if let Some(cedar) = rule.cedar.as_mut() {
                    *cedar = cedar
                        .replace("@approver(\"self\")", "@approver(\"admin\")")
                        .replace("@min_grade(\"G1\")", "@min_grade(\"G0\")");
                }
                rule.min_grade = ApprovalGrade::G0;
            }
            state.sign_published_pack(pack).expect("sign policy pack");
        }
    }

    let key = state
        .create_deployment_key(
            state.org_id().as_str(),
            CreateDeploymentKeyRequest {
                label: "laptops".into(),
                wave: "w1".into(),
                install_profile: Some(grdr_model::InstallProfile::Protected),
                max_uses: 5,
                ttl_days: 7,
                requires_approval: false,
                readers: Vec::new(),
            },
        )
        .await
        .expect("key");
    let device_key = grdr_crypto::SigningKeypair::generate().expect("keypair");
    let console = ServerSecurityConfig {
        api_token: Some("console-secret".into()),
        operator_token: Some("operator-secret".into()),
        ..Default::default()
    };
    let admit = routes::build_router_with_security(state.clone(), None, console)
        .oneshot(
            Request::post("/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey")
                .header(header::AUTHORIZATION, "Bearer console-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "deployment_key_id": key.key.id,
                        "device_id": "dev-laptop-7",
                        "hostname": "laptop-7",
                        "boot_id": "boot-1",
                        "public_key_b64": device_key.public_key_b64(),
                        "owner_user_id": OWNER,
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(admit.status(), StatusCode::OK);

    let trusted_device_key =
        TrustedKeyInfo::device_key(device_key.key_id(), device_key.public_key_b64());
    let endpoint = crate::device_auth_tests::TestEndpoint::with_key(
        &state,
        device_key.clone(),
        "dev-laptop-7".to_owned(),
    );
    let checkin_proof =
        endpoint.endpoint_request(&state, grdr_wire::device_request::CHECKIN_PATH, b"{}");
    state
        .checkin_device(
            &checkin_proof,
            DeviceCheckinRequest {
                device_id: Some("dev-laptop-7".to_owned()),
                hostname: "laptop-7".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                install_profile: InstallProfile::Protected,
                daemon_version: "0.1.0".to_owned(),
                hook_effective: true,
                agents: Vec::new(),
                mcp_servers: Vec::new(),
                artifacts: Vec::new(),
                user_id: Some("mallory@acme.example".to_owned()),
                user_display: None,
                device_public_key: Some(trusted_device_key),
                last_refusal: None,
                server_tls: None,
                leaving: false,
            },
            Timestamp::now(),
        )
        .await
        .expect("check-in");

    let mut receipt = DecisionReceipt {
        receipt_id: "rcpt-e2e".to_owned(),
        attempt_id: "att-e2e".to_owned(),
        session_id: "sess-e2e".to_owned(),
        device_id: "dev-laptop-7".to_owned(),
        agent_name: "agent".to_owned(),
        action_class: ActionClass::Exec,
        control_point: grdr_model::ControlPoint::Hook,
        target: "cat ~/.aws/credentials".to_owned(),
        verdict: Verdict::StepUp,
        would_be: None,
        rule_id: Some(RULE_ID.to_owned()),
        pack_id: None,
        mode_applied: Some(Mode::Ask),
        grant_id: None,
        reason: "Needs a person".to_owned(),
        next_step: "Ask".to_owned(),
        receipt_digest: "digest".to_owned(),
        decided_at: Timestamp::now(),
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    };
    device_key.sign_receipt(&mut receipt).expect("sign receipt");
    let ingest_proof =
        endpoint.endpoint_request(&state, grdr_wire::device_request::INGEST_PATH, b"{}");
    state
        .ingest_batch(
            &ingest_proof,
            BatchEventsInput {
                device_id: "dev-laptop-7".to_owned(),
                attempts: Vec::new(),
                receipts: vec![receipt],
            },
        )
        .await
        .expect("ingest");
    let approval_id = {
        let guard = state.inner.read().await;
        assert_eq!(
            guard
                .device_owners
                .get("dev-laptop-7")
                .map(|o| o.user_id.as_str()),
            Some(OWNER),
            "the check-in did not change who the device belongs to"
        );
        guard
            .approvals
            .iter()
            .find(|a| a.device_id == "dev-laptop-7")
            .map(|a| a.id.clone())
            .expect("the Ask was recorded")
    };

    assert_eq!(
        signed_press(&state, "U01DANA", &approval_id).await,
        StatusCode::FORBIDDEN,
        "the person the device was enrolled for cannot approve its Ask"
    );
    assert_eq!(
        signed_press(&state, "U02ALICE", &approval_id).await,
        StatusCode::OK
    );
    assert!(matches!(
        state_of(&state, &approval_id).await,
        ApprovalState::Approved { .. }
    ));
}

#[tokio::test]
async fn chat_callback_uses_configured_non_default_organisation_for_secret_pack_and_decision() {
    let alpha = "org-alpha";
    let state = crate::store::organisation_tests::tenant_with_id("Alpha", OWNER, alpha);
    let worker = OutboxWorker::for_app_state(&state).expect("worker");
    worker
        .set_org_secret(state.org_id(), "chat-key", SIGNING_SECRET.to_owned())
        .expect("secret");
    let mut alpha_spec = spec();
    alpha_spec.organisation_id = alpha.to_owned();
    alpha_spec.instance_id = "slack-alpha".to_owned();
    state.chat.load(vec![alpha_spec]).expect("load");
    {
        let mut guard = state.inner.write().await;
        for pack in guard.org_packs_mut(alpha) {
            for rule in pack.rules.iter_mut().filter(|r| r.id == RULE_ID) {
                if let Some(cedar) = rule.cedar.as_mut() {
                    *cedar = cedar
                        .replace("@approver(\"self\")", "@approver(\"admin\")")
                        .replace("@min_grade(\"G1\")", "@min_grade(\"G0\")");
                }
                rule.min_grade = ApprovalGrade::G0;
            }
        }
        guard
            .respond
            .register_tenant_binding(alpha, Some("sess-1"), Some("dev-alpha"))
            .expect("bind alpha");
        guard
            .respond
            .register_tenant_binding("org-beta", Some("sess-beta"), Some("dev-beta"))
            .expect("bind beta");
        guard.devices.push(device("dev-alpha", None));
        guard.devices.push(device("dev-beta", None));
        guard.device_owners.insert(
            "dev-alpha".to_owned(),
            DeviceOwner {
                user_id: OWNER.to_owned(),
                bound_at: Timestamp::from_second(Timestamp::now().as_second() - 3_600)
                    .expect("time"),
            },
        );
        guard.device_owners.insert(
            "dev-beta".to_owned(),
            DeviceOwner {
                user_id: OWNER.to_owned(),
                bound_at: Timestamp::from_second(Timestamp::now().as_second() - 3_600)
                    .expect("time"),
            },
        );
        guard
            .approvals
            .insert(0, approval("apr_alpha_chat", "dev-alpha"));
        let mut beta_apr = approval("apr_beta_chat", "dev-beta");
        beta_apr.session_id = "sess-beta".to_owned();
        guard.approvals.insert(0, beta_apr);
    }

    let press_alpha_route = |approval_id: &str| {
        let state = state.clone();
        let approval_id = approval_id.to_owned();
        async move {
            let now = Timestamp::now().as_second();
            let body = slack_press("U02ALICE", &approval_id);
            routes::build_router(state, None)
                .oneshot(
                    Request::post("/v1/adapters/chat/slack-alpha/callback")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .header("x-slack-request-timestamp", now.to_string())
                        .header("x-slack-signature", signature(now, &body))
                        .body(Body::from(body))
                        .expect("request"),
                )
                .await
                .expect("response")
                .status()
        }
    };

    assert_eq!(
        press_alpha_route("apr_beta_chat").await,
        StatusCode::FORBIDDEN,
        "org-alpha callback must reject approvals owned by org-beta"
    );
    assert!(matches!(
        state_of(&state, "apr_beta_chat").await,
        ApprovalState::Pending { .. }
    ));

    let mut rx = state.live_tx.subscribe();
    assert_eq!(press_alpha_route("apr_alpha_chat").await, StatusCode::OK);
    assert!(matches!(
        state_of(&state, "apr_alpha_chat").await,
        ApprovalState::Approved { .. }
    ));

    let guard = state.inner.read().await;
    let alpha_audit = state
        .audit_snapshot_for(&guard, alpha)
        .expect("alpha audit");
    let default_audit = state
        .audit_snapshot_for(&guard, FIXTURE_ID)
        .expect("default audit");
    assert!(
        alpha_audit
            .iter()
            .any(|e| e.kind == "approval.granted" && e.target == "apr_alpha_chat")
    );
    assert!(
        !default_audit
            .iter()
            .any(|e| e.target == "apr_alpha_chat" || e.kind == "approval.granted")
    );
    let mut live_tenants = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        live_tenants.push(ev.tenant);
    }
    assert_eq!(live_tenants, vec![alpha.to_owned()]);
}
