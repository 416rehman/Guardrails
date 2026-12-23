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
use axum::http::{HeaderMap, Request, StatusCode};

use grdr_crypto::verify_bytes;
use grdr_model::{
    ActionClass, ApprovalGrade, CheckinRefusal, ContainmentOrigin, ContainmentRecord,
    CreateRuleInput, DeviceCheckinRequest, DeviceCheckinResponse, Grant, GrantScope,
    InstallProfile, KillScope, Mode, RuleMatch, SignatureStatus, SigningKeypairExt as _,
    TrustedKeyInfo, verify_grant, verify_pack,
};
use grdr_os_clock::SystemClock;
use grdr_uplink::allowlist::AllowEntry;
use grdr_uplink::auth::{FleetTrustAnchor, Rfc9421RequestHeaders};
use grdr_uplink::dialer::NetworkMode;
use grdr_uplink::worker::{UplinkWorkerConfig, UplinkWorkerState};
use grdr_wire::WireError;
use grdr_wire::checkin_reply::{CHECKIN_SIGNATURE_DOMAIN, open_checkin_reply};
use grdr_wire::device_request::{CHECKIN_PATH, ENROL_DEVICE_PATH};
use grdr_wire::fleet_response::{
    HEADER_CHECKIN_SIGNATURE, HEADER_CONTENT_DIGEST, HEADER_REQUEST_BINDING, HEADER_RESPONSE_CERT,
    HEADER_SERVER_TIME, HEADER_SIGNATURE, HEADER_SIGNATURE_INPUT, ResponseKeyCertificate,
    response_signature_ttl_s,
};
use grdr_wire::messages::{UplinkCommandFrame, UplinkEventFrame};
use jiff::Timestamp;
use tokio::runtime::Runtime;
use tower::ServiceExt as _;

use crate::routes;
use crate::store::{AppState, StorageBackend};

use crate::device_auth_tests::{
    HOST as FLEET_HOST, TestEndpoint, deployment_key, request_with_proof, test_device_id,
};

const DEVICE_LABEL: &str = "dev-e2e-1";

struct Fleet {
    runtime: Runtime,
    state: AppState,
    app: Router,
    pinned: Vec<TrustedKeyInfo>,
}

struct Device {
    endpoint: TestEndpoint,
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
        let state = AppState::init(StorageBackend::Memory, false)
            .expect("server state")
            .with_placed_fleet_key();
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
            deployment_root: grdr_uplink::deployment_root::DeploymentRootPin::Unpinned,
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
        self.post(request_with_proof(
            CHECKIN_PATH,
            body.to_vec(),
            request,
            None,
        ))
    }

    fn seed_grant_and_kill_switch(&self) -> Grant {
        let now = Timestamp::now();
        let mut grant = Grant {
            grant_id: "grant-e2e".to_owned(),
            rule_id: "rule-e2e".to_owned(),
            session_id: "sess-e2e".to_owned(),
            device_id: test_device_id(DEVICE_LABEL),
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
            guard.containments_by_org.insert(
                crate::auth::DEFAULT_TENANT.to_owned(),
                vec![ContainmentRecord::kill(
                    "cnt-drill".to_owned(),
                    ContainmentOrigin::Server,
                    (KillScope::Organisation, "org-default".to_owned()),
                    "containment drill".to_owned(),
                    now,
                )],
            );
        });
        grant
    }
}

impl Device {
    fn enrol(fleet: &Fleet, anchor: FleetTrustAnchor) -> Self {
        let clock = SystemClock::new();
        let endpoint = TestEndpoint::named(&fleet.state, DEVICE_LABEL);
        fleet
            .runtime
            .block_on(endpoint.enrol(&fleet.app, &fleet.state, "host-e2e"));
        let stage_dir = crate::boot_config::private_test_base_dir()
            .join(format!("grdr-server-e2e-{}", uuid::Uuid::now_v7().simple()));
        let worker = UplinkWorkerState::with_config(
            stage_dir.clone(),
            UplinkWorkerConfig {
                device_id: test_device_id(DEVICE_LABEL),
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
            endpoint,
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
            device_id: Some(test_device_id(DEVICE_LABEL)),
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
            server_tls: None,
            leaving: false,
            inventory_delta: None,
            containment_acks: Vec::new(),
        })
        .expect("request json");
        let headers = self.endpoint.headers(CHECKIN_PATH, &body);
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
        .block_on(fleet.state.create_rule(
            crate::store::policy_ops::PolicyWriter::for_test("fleet-test"),
            CreateRuleInput {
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
            },
        ))
        .expect("publish reviewed policy");
    let grant = fleet.seed_grant_and_kill_switch();
    let mut device = Device::enrol(&fleet, fleet.anchor());

    let (body, request) = device.request();
    let reply = fleet.check_in(&body, &request);
    assert_eq!(reply.status, StatusCode::OK);

    let event = device.receive(&body, &request, &reply);
    assert!(event.degraded_reason.is_empty(), "{event:?}");
    assert_eq!(event.checkin_blob, reply.body);

    let applied = daemon_opens(&fleet.pinned, &event)
        .expect("the daemon verifier accepts the proof the worker forwards");
    let (server_packs, server_containments) = fleet.runtime.block_on(async {
        let guard = fleet.state.inner.read().await;
        (
            guard.packs_for(crate::auth::DEFAULT_TENANT).to_vec(),
            guard.containments_for(crate::auth::DEFAULT_TENANT).to_vec(),
        )
    });
    assert_eq!(applied.device.id, test_device_id(DEVICE_LABEL));
    assert!(!applied.packs.is_empty());
    assert_eq!(applied.packs, server_packs);
    assert_eq!(applied.grants, vec![grant]);
    assert_eq!(applied.containments, server_containments);
    assert_eq!(applied.containments.len(), 1);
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
    let device = Device::enrol(&fleet, fleet.anchor());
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
    let mut device = Device::enrol(&fleet, fleet.anchor());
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
    let mut device = Device::enrol(&fleet, fleet.anchor());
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

    let mut anchor = pinned_fleet.anchor();
    anchor.deployment_id = rogue_fleet.state.fleet_replies.deployment_id().to_owned();
    let mut device = Device::enrol(&rogue_fleet, anchor);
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
fn reply_is_bound_to_the_verified_signature() {
    let fleet = Fleet::start();
    let device = Device::enrol(&fleet, fleet.anchor());
    let (body, proof) = device.request();
    let mut request = request_with_proof(CHECKIN_PATH, body, &proof, None);
    request
        .headers_mut()
        .insert(HEADER_REQUEST_BINDING, "c2hvcnQ=".parse().unwrap());
    let reply = fleet.post(request);
    assert_eq!(reply.status, StatusCode::OK);
    assert!(
        reply
            .header(HEADER_SIGNATURE_INPUT)
            .contains(&proof.request_sig_digest_b64)
    );
    assert!(!reply.header(HEADER_SIGNATURE_INPUT).contains("c2hvcnQ="));
}

#[test]
fn the_fleet_key_never_signs_a_reply() {
    let fleet = Fleet::start();
    let device = Device::enrol(&fleet, fleet.anchor());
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

fn report_from(fleet: &Fleet, name: &str, refusal: Option<CheckinRefusal>) -> Reply {
    let endpoint = TestEndpoint::named(&fleet.state, name);
    let mut report = endpoint.report(name);
    report["lastRefusal"] = serde_json::to_value(refusal).unwrap();
    let exists = fleet.runtime.block_on(async {
        fleet
            .state
            .inner
            .read()
            .await
            .devices
            .iter()
            .any(|device| device.id == endpoint.id)
    });
    if exists {
        fleet.post(endpoint.request(CHECKIN_PATH, &report, None))
    } else {
        let key = fleet.runtime.block_on(deployment_key(&fleet.state, 1));
        fleet.post(endpoint.request(ENROL_DEVICE_PATH, &report, Some(&key.plaintext_token)))
    }
}

#[test]
fn a_device_receives_only_active_grants_that_name_it() {
    let fleet = Fleet::start();
    let mine = grant_for(&test_device_id("dev-a"), "grant-a", &fleet);
    let theirs = grant_for(&test_device_id("dev-b"), "grant-b", &fleet);
    let unscoped = grant_for("*", "grant-all", &fleet);
    let mut spent = grant_for(&test_device_id("dev-a"), "grant-spent", &fleet);
    spent.remaining_uses = Some(0);
    spent.expires_at = Some(Timestamp::now());
    fleet.runtime.block_on(async {
        let mut guard = fleet.state.inner.write().await;
        guard.grants.extend([mine, theirs, unscoped, spent]);
    });

    let granted = |device_id: &str| -> Vec<String> {
        let reply = report_from(&fleet, device_id, None);
        let opened = reply_opens(&fleet.pinned, &reply).expect("reply opens");
        opened.grants.into_iter().map(|g| g.grant_id).collect()
    };
    assert_eq!(granted("dev-a"), ["grant-a"]);
    assert_eq!(granted("dev-b"), ["grant-b"]);
    assert!(granted("dev-c").is_empty());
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
            let device = guard
                .devices
                .iter()
                .find(|d| d.id == test_device_id("dev-r"))
                .cloned();
            let audited = guard
                .audit
                .iter()
                .filter(|a| {
                    a.kind == "device.checkin_refused" && a.target == test_device_id("dev-r")
                })
                .count();
            (device.and_then(|d| d.last_refusal), audited)
        })
    };

    assert_eq!(
        report_from(&fleet, "dev-r", Some(refusal.clone())).status,
        StatusCode::OK
    );
    assert_eq!(device_state(&fleet), (Some(refusal.clone()), 1));
    report_from(&fleet, "dev-r", Some(refusal.clone()));
    assert_eq!(device_state(&fleet), (Some(refusal.clone()), 1));

    let later = CheckinRefusal {
        refused_at: refusal
            .refused_at
            .checked_add(jiff::SignedDuration::from_secs(5))
            .expect("later"),
        ..refusal.clone()
    };
    assert_eq!(
        report_from(&fleet, "dev-r", Some(later.clone())).status,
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
    report_from(&fleet, "dev-r", Some(other_code.clone()));
    assert_eq!(device_state(&fleet), (Some(other_code), 2));

    let reply = report_from(&fleet, "dev-r", None);
    let opened = reply_opens(&fleet.pinned, &reply).expect("reply opens");
    assert_eq!(opened.device.last_refusal, None);
    assert_eq!(device_state(&fleet), (None, 2));

    let bad = CheckinRefusal {
        code: "not a code <script>".to_owned(),
        refused_at: Timestamp::now(),
    };
    assert_eq!(
        report_from(&fleet, "dev-r", Some(bad)).status,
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
        report_from(&fleet, "dev-f", Some(ahead.clone())).status,
        StatusCode::OK
    );
    let after = Timestamp::now();
    let (device, audited) = fleet.runtime.block_on(async {
        let guard = fleet.state.inner.read().await;
        let audited = guard
            .audit
            .iter()
            .filter(|a| a.kind == "device.checkin_refused" && a.target == test_device_id("dev-f"))
            .count();
        (
            guard
                .devices
                .iter()
                .find(|d| d.id == test_device_id("dev-f"))
                .cloned(),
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

    report_from(&fleet, "dev-f", Some(ahead));
    let audited_again = fleet.runtime.block_on(async {
        let guard = fleet.state.inner.read().await;
        guard
            .audit
            .iter()
            .filter(|a| a.kind == "device.checkin_refused" && a.target == test_device_id("dev-f"))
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
            policy_change: None,
            id: "aud_seed".to_owned(),
            timestamp: Timestamp::now(),
            kind: "test.filler".to_owned(),
            actor: "test".to_owned(),
            summary: "filler".to_owned(),
            target: "none".to_owned(),
            org_id: None,
        });
        guard.audit = vec![filler; 700];
        guard.audit.len()
    });
    assert_eq!(retained, 700);
    report_from(&fleet, "dev-t", None);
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
    let endpoint = TestEndpoint::named(&fleet.state, "claimed");
    let claimed = endpoint.key.public_info_for(&grdr_model::KeyPurpose::ALL);
    let mut report = endpoint.report("claimed");
    report["devicePublicKey"] = serde_json::to_value(&claimed).unwrap();
    let token = fleet
        .runtime
        .block_on(deployment_key(&fleet.state, 1))
        .plaintext_token
        .clone();
    assert_eq!(
        fleet
            .post(endpoint.request(ENROL_DEVICE_PATH, &report, Some(&token)))
            .status,
        StatusCode::OK
    );
    let stored = fleet
        .runtime
        .block_on(async {
            let guard = fleet.state.inner.read().await;
            guard
                .devices
                .iter()
                .find(|device| device.id == endpoint.id)
                .and_then(|device| device.public_key.clone())
        })
        .expect("the device key is stored");
    assert_eq!(stored.key_id, claimed.key_id);
    assert_eq!(stored.purposes, grdr_model::KeyPurpose::DEVICE_REPORTED);
}
