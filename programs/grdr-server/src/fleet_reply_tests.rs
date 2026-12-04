// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A real `grdr-server` check-in reply against the real `grdr-uplink` worker verification and the
//! shared check-in verifier that `grdr-daemon` applies before it trusts a reply.
//!
//! The worker owns a Tokio runtime of its own, so these tests are synchronous and drive the
//! router on a runtime that the fleet fixture holds.

#![cfg(test)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};

use grdr_crypto::{SigningKeypair, verify_bytes};
use grdr_model::{
    ActionClass, ApprovalGrade, CheckinRefusal, CreateRuleInput, DeviceCheckinRequest,
    DeviceCheckinResponse, Grant, GrantScope, InstallProfile, KillScope, KillSwitchState, Mode,
    RuleMatch, SignatureStatus, SigningKeypairExt as _, TrustedKeyInfo, verify_grant, verify_pack,
};
use grdr_os_clock::SystemClock;
use grdr_uplink::allowlist::AllowEntry;
use grdr_uplink::auth::{
    EphemeralTransportSigner, FleetTrustAnchor, RequestKind, Rfc9421RequestHeaders,
    TransportKeyCertificate,
};
use grdr_uplink::dialer::NetworkMode;
use grdr_uplink::worker::{UplinkWorkerConfig, UplinkWorkerState};
use grdr_wire::WireError;
use grdr_wire::checkin_reply::{CHECKIN_SIGNATURE_DOMAIN, open_checkin_reply};
use grdr_wire::fleet_response::{
    HEADER_CHECKIN_SIGNATURE, HEADER_CONTENT_DIGEST, HEADER_REQUEST_BINDING, HEADER_RESPONSE_CERT,
    HEADER_SERVER_TIME, HEADER_SIGNATURE, HEADER_SIGNATURE_INPUT, ResponseKeyCertificate,
    response_signature_ttl_s,
};
use grdr_wire::generate_nonce;
use grdr_wire::messages::{UplinkCommandFrame, UplinkEventFrame};
use jiff::Timestamp;
use tokio::runtime::Runtime;
use tower::ServiceExt as _;

use crate::routes;
use crate::store::{AppState, StorageBackend};

const CHECKIN_PATH: &str = "/grdr.api.inventory.v1alpha1.InventoryService/DeviceCheckin";
const DEVICE_ID: &str = "dev-e2e-1";
const FLEET_HOST: &str = "fleet.example.test";
const ENROLL_TOKEN: &str = "test-enroll-token";

struct Fleet {
    runtime: Runtime,
    state: AppState,
    app: Router,
    pinned: Vec<TrustedKeyInfo>,
}

struct Device {
    signer: EphemeralTransportSigner,
    worker: UplinkWorkerState,
    stage_dir: PathBuf,
    clock: SystemClock,
}

#[derive(Clone)]
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }
}

impl Fleet {
    fn start() -> Self {
        let state = AppState::init(StorageBackend::Memory, false).expect("server state");
        let app = routes::build_router(state.clone(), None);
        let pinned = state.trusted_keys();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        Self {
            runtime,
            state,
            app,
            pinned,
        }
    }

    fn anchor(&self) -> FleetTrustAnchor {
        FleetTrustAnchor {
            deployment_id: self.state.fleet_replies.deployment_id().to_owned(),
            fleet_public_keys: self
                .pinned
                .iter()
                .map(|k| (k.key_id.clone(), k.public_key_b64.clone()))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    fn post(&self, request: Request<Body>) -> Reply {
        self.runtime.block_on(async {
            let response = self
                .app
                .clone()
                .oneshot(request)
                .await
                .expect("router answers");
            let status = response.status();
            let headers = response.headers().clone();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("reply body")
                .to_vec();
            Reply {
                status,
                headers,
                body,
            }
        })
    }

    fn check_in(&self, body: &[u8], request: &Rfc9421RequestHeaders) -> Reply {
        self.post(
            Request::post(CHECKIN_PATH)
                .header(header::CONTENT_TYPE, "application/json")
                .header(HEADER_CONTENT_DIGEST, &request.content_digest)
                .header("grdr-device", &request.grdr_device)
                .header(HEADER_REQUEST_BINDING, &request.request_sig_digest_b64)
                .header(HEADER_SIGNATURE_INPUT, &request.signature_input)
                .header(HEADER_SIGNATURE, &request.signature)
                .header("grdr-cert", &request.grdr_cert_b64)
                .header("x-guardrails-enroll-token", ENROLL_TOKEN)
                .body(Body::from(body.to_vec()))
                .expect("request"),
        )
    }

    fn seed_grant_and_kill_switch(&self) -> Grant {
        let now = Timestamp::now();
        let mut grant = Grant {
            grant_id: "grant-e2e".to_owned(),
            rule_id: "rule-e2e".to_owned(),
            session_id: "sess-e2e".to_owned(),
            device_id: DEVICE_ID.to_owned(),
            action_class: ActionClass::Exec,
            target_pattern: "echo *".to_owned(),
            scope: GrantScope::OneHour,
            grade: ApprovalGrade::G2,
            granted_at: now,
            expires_at: now.checked_add(jiff::SignedDuration::from_secs(3_600)).ok(),
            remaining_uses: None,
            note: String::new(),
            key_id: None,
            signature: None,
        };
        self.state
            .signing_key
            .sign_grant(&mut grant)
            .expect("sign grant");
        self.runtime.block_on(async {
            let mut guard = self.state.inner.write().await;
            guard.grants.push(grant.clone());
            guard.kill_switch = KillSwitchState::Killed {
                scope: KillScope::Organisation,
                target_id: "org-default".to_owned(),
                reason: "containment drill".to_owned(),
                issued_at: now,
            };
        });
        grant
    }
}

impl Device {
    fn enrol(anchor: FleetTrustAnchor) -> Self {
        let clock = SystemClock::new();
        let now_s = Timestamp::now().as_second();
        let device_key = SigningKeypair::generate().expect("device key");
        let transport_key = SigningKeypair::generate().expect("transport key");
        let cert = TransportKeyCertificate::issue(
            &device_key,
            DEVICE_ID,
            anchor.deployment_id.as_str(),
            &transport_key,
            now_s.saturating_sub(60),
            3_600,
        )
        .expect("transport cert");
        let signer = EphemeralTransportSigner::new_verified_against_device(
            transport_key,
            cert,
            &device_key.public_key_b64(),
            now_s,
        )
        .expect("signer");
        let stage_dir =
            std::env::temp_dir().join(format!("grdr-server-e2e-{}", uuid::Uuid::now_v7().simple()));
        let worker = UplinkWorkerState::with_config(
            stage_dir.clone(),
            UplinkWorkerConfig {
                device_id: DEVICE_ID.to_owned(),
                network_mode: NetworkMode::Isolated {
                    allow_list: vec![AllowEntry::parse(FLEET_HOST).expect("allow entry")],
                },
                pinned_anchor: Some(anchor),
                ..UplinkWorkerConfig::default()
            },
            &clock,
        )
        .expect("worker");
        Self {
            signer,
            worker,
            stage_dir,
            clock,
        }
    }

    fn request(&self) -> (Vec<u8>, Rfc9421RequestHeaders) {
        self.request_reporting(None)
    }

    fn request_reporting(
        &self,
        last_refusal: Option<CheckinRefusal>,
    ) -> (Vec<u8>, Rfc9421RequestHeaders) {
        let body = serde_json::to_vec(&DeviceCheckinRequest {
            device_id: Some(DEVICE_ID.to_owned()),
            hostname: "host-e2e".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            install_profile: InstallProfile::User,
            daemon_version: "0.1.0".to_owned(),
            hook_effective: true,
            agents: Vec::new(),
            mcp_servers: Vec::new(),
            artifacts: Vec::new(),
            user_id: None,
            user_display: None,
            device_public_key: None,
            last_refusal,
        })
        .expect("request json");
        let headers = self
            .signer
            .sign_request(
                "POST",
                &format!("https://{FLEET_HOST}{CHECKIN_PATH}"),
                &body,
                RequestKind::CheckIn,
                Timestamp::now().as_second(),
                Some(&generate_nonce().expect("nonce")),
            )
            .expect("signed request");
        (body, headers)
    }

    fn receive(
        &mut self,
        request_body: &[u8],
        request: &Rfc9421RequestHeaders,
        reply: &Reply,
    ) -> UplinkEventFrame {
        let response_cert =
            ResponseKeyCertificate::from_header_b64(reply.header(HEADER_RESPONSE_CERT)).ok();
        let payload = serde_json::to_vec(&serde_json::json!({
            "server_url": format!("https://{FLEET_HOST}/v1/checkin"),
            "resolved_ips": ["93.184.216.34"],
            "request_json": request_body,
            "request_headers": request,
            "content_digest": reply.header(HEADER_CONTENT_DIGEST),
            "signature_input": reply.header(HEADER_SIGNATURE_INPUT),
            "signature": reply.header(HEADER_SIGNATURE),
            "response_cert": response_cert,
            "server_time_unix_s": reply.header(HEADER_SERVER_TIME).parse::<i64>().unwrap_or_default(),
            "response_payload": reply.body,
            "checkin_signature_b64": reply.header(HEADER_CHECKIN_SIGNATURE),
        }))
        .expect("directive json");
        self.worker.handle_command(
            &UplinkCommandFrame {
                command_id: "e2e-checkin".to_owned(),
                action: "check_in".to_owned(),
                lane: "checkin".to_owned(),
                seq_hint: 0,
                payload,
            },
            &self.clock,
        )
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.stage_dir);
    }
}

fn daemon_opens(
    pinned: &[TrustedKeyInfo],
    event: &UplinkEventFrame,
) -> Result<DeviceCheckinResponse, WireError> {
    let cert = ResponseKeyCertificate::from_header_b64(&event.checkin_response_cert_b64)?;
    open_checkin_reply(
        pinned,
        &event.checkin_blob,
        &event.checkin_signature_b64,
        &cert,
    )
}

fn reply_opens(
    pinned: &[TrustedKeyInfo],
    reply: &Reply,
) -> Result<DeviceCheckinResponse, WireError> {
    let cert = ResponseKeyCertificate::from_header_b64(reply.header(HEADER_RESPONSE_CERT))?;
    open_checkin_reply(
        pinned,
        &reply.body,
        reply.header(HEADER_CHECKIN_SIGNATURE),
        &cert,
    )
}

#[test]
fn server_reply_is_accepted_by_the_uplink_worker_and_the_daemon_verifier() {
    let fleet = Fleet::start();
    fleet
        .runtime
        .block_on(fleet.state.create_rule(CreateRuleInput {
            pack_id: None,
            title: "Observe Git commands".into(),
            description: "Record Git activity".into(),
            mode: Mode::Watch,
            min_grade: None,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::Exec],
                target_prefixes: vec!["git".into()],
                target_contains: Vec::new(),
                agents: Vec::new(),
            },
            reason_template: "Git command observed".into(),
            cedar: None,
        }))
        .expect("publish reviewed policy");
    let grant = fleet.seed_grant_and_kill_switch();
    let mut device = Device::enrol(fleet.anchor());

    let (body, request) = device.request();
    let reply = fleet.check_in(&body, &request);
    assert_eq!(reply.status, StatusCode::OK);

    let event = device.receive(&body, &request, &reply);
    assert!(event.degraded_reason.is_empty(), "{event:?}");
    assert_eq!(event.checkin_blob, reply.body);

    let applied = daemon_opens(&fleet.pinned, &event)
        .expect("the daemon verifier accepts the proof the worker forwards");
    let (server_packs, server_kill_switch) = fleet.runtime.block_on(async {
        let guard = fleet.state.inner.read().await;
        (guard.packs.clone(), guard.kill_switch.clone())
    });
    assert_eq!(applied.device.id, DEVICE_ID);
    assert!(!applied.packs.is_empty());
    assert_eq!(applied.packs, server_packs);
    assert_eq!(applied.grants, vec![grant]);
    assert_eq!(applied.kill_switch, server_kill_switch);
    assert_eq!(applied.trusted_keys, fleet.pinned);
    for pack in &applied.packs {
        assert_eq!(verify_pack(pack, &fleet.pinned), SignatureStatus::Verified);
    }
    for grant in &applied.grants {
        assert_eq!(
            verify_grant(grant, &fleet.pinned),
            SignatureStatus::Verified
        );
    }
}

#[test]
fn reply_carries_matching_time_binding_and_certificate_fields() {
    let fleet = Fleet::start();
    let device = Device::enrol(fleet.anchor());
    let (body, request) = device.request();
    let reply = fleet.check_in(&body, &request);

    let input = reply.header(HEADER_SIGNATURE_INPUT);
    let created: i64 = reply
        .header(HEADER_SERVER_TIME)
        .parse()
        .expect("server time header");
    assert!(input.contains(&format!(
        "created={created};expires={};",
        created.saturating_add(response_signature_ttl_s().expect("limits"))
    )));
    assert!(input.contains(&format!("req=\"{}\"", request.request_sig_digest_b64)));

    let cert = ResponseKeyCertificate::from_header_b64(reply.header(HEADER_RESPONSE_CERT))
        .expect("cert header");
    assert_eq!(
        Some(cert.fleet_key_id.as_str()),
        fleet.pinned.first().map(|k| k.key_id.as_str())
    );
    assert_eq!(
        cert.deployment_id,
        fleet.state.fleet_replies.deployment_id()
    );
    assert!(input.contains(&format!("keyid=\"{}\"", cert.response_key_id)));
    assert!(cert.not_before_unix_s <= created && created <= cert.not_after_unix_s);
}

#[test]
fn replayed_reply_is_refused_by_the_worker() {
    let fleet = Fleet::start();
    let mut device = Device::enrol(fleet.anchor());
    let (body, request) = device.request();
    let reply = fleet.check_in(&body, &request);

    assert!(
        device
            .receive(&body, &request, &reply)
            .degraded_reason
            .is_empty()
    );
    let replay = device.receive(&body, &request, &reply);
    assert!(
        replay.degraded_reason.contains("GRDR-UPLINK-0006"),
        "{replay:?}"
    );
    assert!(replay.degraded_reason.contains("replayed"), "{replay:?}");
}

impl Device {
    fn accepted_round_trip(&mut self, fleet: &Fleet) -> Reply {
        let (body, request) = self.request();
        let reply = fleet.check_in(&body, &request);
        let event = self.receive(&body, &request, &reply);
        assert!(
            event.degraded_reason.is_empty(),
            "control round trip: {event:?}"
        );
        reply
    }
}

#[test]
fn tampered_or_misbound_reply_is_refused_with_a_coded_error() {
    let fleet = Fleet::start();
    let mut device = Device::enrol(fleet.anchor());
    device.accepted_round_trip(&fleet);

    let (body, request) = device.request();
    let reply = fleet.check_in(&body, &request);
    let mut changed_byte = reply.clone();
    let last = changed_byte.body.last_mut().expect("non-empty reply");
    *last ^= 1;
    let refused = device.receive(&body, &request, &changed_byte);
    assert!(
        refused.degraded_reason.contains("GRDR-UPLINK-0006"),
        "{refused:?}"
    );
    assert!(
        refused.degraded_reason.contains("content-digest mismatch"),
        "{refused:?}"
    );
    assert!(refused.checkin_blob.is_empty());

    let compromised_uplink = reply_opens(&fleet.pinned, &changed_byte)
        .expect_err("the daemon verifier refuses changed bytes the uplink let through");
    assert_eq!(compromised_uplink.code(), "GRDR-WIRE-0006");

    let (other_body, other_request) = device.request();
    let misbound = device.receive(&other_body, &other_request, &reply);
    assert!(
        misbound.degraded_reason.contains("GRDR-UPLINK-0006"),
        "{misbound:?}"
    );
    assert!(
        misbound.degraded_reason.contains("req binding"),
        "{misbound:?}"
    );
}

#[test]
fn reply_from_an_unpinned_server_key_is_refused() {
    let pinned_fleet = Fleet::start();
    let rogue_fleet = Fleet::start();
    Device::enrol(rogue_fleet.anchor()).accepted_round_trip(&rogue_fleet);

    let mut anchor = pinned_fleet.anchor();
    anchor.deployment_id = rogue_fleet.state.fleet_replies.deployment_id().to_owned();
    let mut device = Device::enrol(anchor);
    let (body, request) = device.request();
    let reply = rogue_fleet.check_in(&body, &request);
    assert_eq!(reply.status, StatusCode::OK);

    let refused = device.receive(&body, &request, &reply);
    assert!(
        refused.degraded_reason.contains("GRDR-UPLINK-0006"),
        "{refused:?}"
    );
    assert!(
        refused.degraded_reason.contains("unpinned fleet_key_id"),
        "{refused:?}"
    );
    assert!(refused.checkin_blob.is_empty());
    assert!(reply_opens(&pinned_fleet.pinned, &reply).is_err());
}

#[test]
fn request_without_a_usable_binding_gets_the_body_proof_but_no_transport_proof() {
    let fleet = Fleet::start();
    let (body, _) = Device::enrol(fleet.anchor()).request();
    for binding in [None, Some("c2hvcnQ="), Some("not base64 \" at all")] {
        let mut builder = Request::post(CHECKIN_PATH)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-guardrails-enroll-token", ENROLL_TOKEN);
        if let Some(value) = binding {
            builder = builder.header(HEADER_REQUEST_BINDING, value);
        }
        let reply = fleet.post(builder.body(Body::from(body.clone())).expect("request"));
        assert_eq!(reply.status, StatusCode::OK, "{binding:?}");
        for name in [
            HEADER_SIGNATURE,
            HEADER_SIGNATURE_INPUT,
            HEADER_SERVER_TIME,
            HEADER_CONTENT_DIGEST,
        ] {
            assert!(!reply.headers.contains_key(name), "{binding:?} {name}");
        }
        reply_opens(&fleet.pinned, &reply)
            .unwrap_or_else(|e| panic!("{binding:?}: body proof must verify: {e}"));
    }
}

#[test]
fn the_fleet_key_never_signs_a_reply() {
    let fleet = Fleet::start();
    let device = Device::enrol(fleet.anchor());
    let (body, request) = device.request();
    let reply = fleet.check_in(&body, &request);
    let sig = reply.header(HEADER_CHECKIN_SIGNATURE);
    let fleet_key = fleet.pinned.first().expect("pinned key");
    assert!(
        verify_bytes(
            &fleet_key.public_key_b64,
            CHECKIN_SIGNATURE_DOMAIN,
            &reply.body,
            sig
        )
        .is_err()
    );
}

fn grant_for(device_id: &str, id: &str, fleet: &Fleet) -> Grant {
    let now = Timestamp::now();
    let mut grant = Grant {
        grant_id: id.to_owned(),
        rule_id: "rule-e2e".to_owned(),
        session_id: "sess-e2e".to_owned(),
        device_id: device_id.to_owned(),
        action_class: ActionClass::Exec,
        target_pattern: "echo *".to_owned(),
        scope: GrantScope::OneHour,
        grade: ApprovalGrade::G2,
        granted_at: now,
        expires_at: now.checked_add(jiff::SignedDuration::from_secs(3_600)).ok(),
        remaining_uses: None,
        note: String::new(),
        key_id: None,
        signature: None,
    };
    fleet
        .state
        .signing_key
        .sign_grant(&mut grant)
        .expect("sign grant");
    grant
}

fn unbound_checkin(fleet: &Fleet, device_id: &str, refusal: Option<CheckinRefusal>) -> Reply {
    unbound_checkin_with_key(fleet, device_id, refusal, None)
}

fn unbound_checkin_with_key(
    fleet: &Fleet,
    device_id: &str,
    refusal: Option<CheckinRefusal>,
    device_public_key: Option<grdr_model::TrustedKeyInfo>,
) -> Reply {
    let body = serde_json::to_vec(&DeviceCheckinRequest {
        device_id: Some(device_id.to_owned()),
        hostname: format!("host-{device_id}"),
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        install_profile: InstallProfile::User,
        daemon_version: "0.1.0".to_owned(),
        hook_effective: true,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        user_id: None,
        user_display: None,
        device_public_key,
        last_refusal: refusal,
    })
    .expect("request json");
    fleet.post(
        Request::post(CHECKIN_PATH)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-guardrails-enroll-token", ENROLL_TOKEN)
            .body(Body::from(body))
            .expect("request"),
    )
}

#[test]
fn a_device_receives_only_the_grants_that_name_it_or_every_device() {
    let fleet = Fleet::start();
    let mine = grant_for("dev-a", "grant-a", &fleet);
    let theirs = grant_for("dev-b", "grant-b", &fleet);
    let shared = grant_for("*", "grant-all", &fleet);
    fleet.runtime.block_on(async {
        let mut guard = fleet.state.inner.write().await;
        guard
            .grants
            .extend([mine.clone(), theirs.clone(), shared.clone()]);
    });

    let granted = |device_id: &str| -> Vec<String> {
        let reply = unbound_checkin(&fleet, device_id, None);
        let opened = reply_opens(&fleet.pinned, &reply).expect("reply opens");
        opened.grants.into_iter().map(|g| g.grant_id).collect()
    };
    assert_eq!(granted("dev-a"), ["grant-a", "grant-all"]);
    assert_eq!(granted("dev-b"), ["grant-b", "grant-all"]);
    assert_eq!(granted("dev-c"), ["grant-all"]);
}

#[test]
fn a_reported_refusal_is_recorded_on_the_device_and_audited_once() {
    let fleet = Fleet::start();
    let refusal = CheckinRefusal {
        code: "GRDR-WIRE-0006".to_owned(),
        refused_at: Timestamp::now()
            .checked_sub(jiff::SignedDuration::from_secs(60))
            .expect("earlier"),
    };
    let device_state = |fleet: &Fleet| {
        fleet.runtime.block_on(async {
            let guard = fleet.state.inner.read().await;
            let device = guard.devices.iter().find(|d| d.id == "dev-r").cloned();
            let audited = guard
                .audit
                .iter()
                .filter(|a| a.kind == "device.checkin_refused" && a.target == "dev-r")
                .count();
            (device.and_then(|d| d.last_refusal), audited)
        })
    };

    assert_eq!(
        unbound_checkin(&fleet, "dev-r", Some(refusal.clone())).status,
        StatusCode::OK
    );
    assert_eq!(device_state(&fleet), (Some(refusal.clone()), 1));
    unbound_checkin(&fleet, "dev-r", Some(refusal.clone()));
    assert_eq!(device_state(&fleet), (Some(refusal.clone()), 1));

    let later = CheckinRefusal {
        refused_at: refusal
            .refused_at
            .checked_add(jiff::SignedDuration::from_secs(5))
            .expect("later"),
        ..refusal.clone()
    };
    assert_eq!(
        unbound_checkin(&fleet, "dev-r", Some(later.clone())).status,
        StatusCode::OK
    );
    assert_eq!(
        device_state(&fleet),
        (Some(later), 1),
        "the same code with a newer time updates the record but adds no audit entry"
    );

    let other_code = CheckinRefusal {
        code: "GRDR-UPLINK-0006".to_owned(),
        ..refusal.clone()
    };
    unbound_checkin(&fleet, "dev-r", Some(other_code.clone()));
    assert_eq!(device_state(&fleet), (Some(other_code), 2));

    let reply = unbound_checkin(&fleet, "dev-r", None);
    let opened = reply_opens(&fleet.pinned, &reply).expect("reply opens");
    assert_eq!(opened.device.last_refusal, None);
    assert_eq!(device_state(&fleet), (None, 2));

    let bad = CheckinRefusal {
        code: "not a code <script>".to_owned(),
        refused_at: Timestamp::now(),
    };
    assert_eq!(
        unbound_checkin(&fleet, "dev-r", Some(bad)).status,
        StatusCode::BAD_REQUEST
    );
}

#[test]
fn a_device_with_a_fast_clock_still_has_its_refusal_recorded_with_the_time_clamped() {
    let fleet = Fleet::start();
    let ahead = CheckinRefusal {
        code: "GRDR-WIRE-0006".to_owned(),
        refused_at: Timestamp::now()
            .checked_add(jiff::SignedDuration::from_secs(3_600))
            .expect("ahead"),
    };
    let before = Timestamp::now();
    assert_eq!(
        unbound_checkin(&fleet, "dev-f", Some(ahead.clone())).status,
        StatusCode::OK
    );
    let after = Timestamp::now();
    let (device, audited) = fleet.runtime.block_on(async {
        let guard = fleet.state.inner.read().await;
        let audited = guard
            .audit
            .iter()
            .filter(|a| a.kind == "device.checkin_refused" && a.target == "dev-f")
            .count();
        (
            guard.devices.iter().find(|d| d.id == "dev-f").cloned(),
            audited,
        )
    });
    let device = device.expect("device recorded");
    let stored = device.last_refusal.expect("refusal recorded");
    assert_eq!(stored.code, ahead.code);
    assert!(stored.refused_at < ahead.refused_at);
    assert!(stored.refused_at <= after, "clamped to the server clock");
    assert!(
        device.last_seen >= before,
        "the check-in itself was accepted"
    );
    assert_eq!(audited, 1);

    unbound_checkin(&fleet, "dev-f", Some(ahead));
    let audited_again = fleet.runtime.block_on(async {
        let guard = fleet.state.inner.read().await;
        guard
            .audit
            .iter()
            .filter(|a| a.kind == "device.checkin_refused" && a.target == "dev-f")
            .count()
    });
    assert_eq!(audited_again, 1);
}

#[test]
fn a_check_in_trims_the_audit_log_to_its_retention_bound() {
    let fleet = Fleet::start();
    let retained = fleet.runtime.block_on(async {
        let mut guard = fleet.state.inner.write().await;
        let template = guard.audit.first().cloned();
        let filler = template.unwrap_or_else(|| grdr_model::AuditEntry {
            organisation: None,
            id: "aud_seed".to_owned(),
            timestamp: Timestamp::now(),
            kind: "test.filler".to_owned(),
            actor: "test".to_owned(),
            summary: "filler".to_owned(),
            target: "none".to_owned(),
        });
        guard.audit = vec![filler; 700];
        guard.audit.len()
    });
    assert_eq!(retained, 700);
    unbound_checkin(&fleet, "dev-t", None);
    let after = fleet
        .runtime
        .block_on(async { fleet.state.inner.read().await.audit.len() });
    assert!(
        after <= 500,
        "audit log holds {after} entries after a check-in"
    );
}

#[test]
fn a_device_key_is_stored_with_the_purposes_the_server_gives_it() {
    let fleet = Fleet::start();
    let claimed = grdr_model::TrustedKeyInfo::new(
        "dev-k-key",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        &grdr_model::KeyPurpose::ALL,
    );
    assert_eq!(
        unbound_checkin_with_key(&fleet, "dev-k", None, Some(claimed)).status,
        StatusCode::OK
    );
    let stored = fleet.runtime.block_on(async {
        let guard = fleet.state.inner.read().await;
        guard
            .devices
            .iter()
            .find(|device| device.id == "dev-k")
            .and_then(|device| device.public_key.clone())
    });
    let stored = stored.expect("the device key is stored");
    assert_eq!(stored.key_id, "dev-k-key");
    assert_eq!(stored.purposes, grdr_model::KeyPurpose::DEVICE_REPORTED);
}
