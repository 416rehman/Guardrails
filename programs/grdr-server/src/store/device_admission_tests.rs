// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use grdr_model::enrolment::DeviceAdmission;
use grdr_model::{CreateDeploymentKeyRequest, DeviceCheckinResponse, SigningKeypairExt as _};
use grdr_wire::checkin_reply::decode_checkin_reply;
use grdr_wire::device_request::{
    CHECKIN_PATH, ENROL_DEVICE_PATH, INGEST_PATH, ROTATE_DEVICE_KEY_PATH,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::auth::{
    AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalKind, ServerSecurityConfig,
};
use crate::bff::OPERATOR_TENANT;
use crate::device_auth::{require_device_administrator, require_tenant_console};
use crate::device_auth_tests::{TestEndpoint, post};
use crate::store::device_admission::CODE_ADMISSION_STATE;
use crate::store::{AppState, StorageBackend};

const CONSOLE_TOKEN: &str = "admission-console-token";
const OPERATOR_TOKEN: &str = "admission-operator-token";
const ADMISSION_METHODS: [&str; 3] = [
    "ListDeviceAdmissions",
    "ApproveDeviceAdmission",
    "ReleaseDevice",
];
const INVENTORY: &str = "/grdr.api.inventory.v1alpha1.InventoryService";

struct Fleet {
    state: AppState,
    app: Router,
}

impl Fleet {
    fn new() -> Self {
        Self::with_backend(StorageBackend::Memory)
    }

    fn with_backend(backend: StorageBackend) -> Self {
        let state = match backend {
            StorageBackend::Disk(ref dir) => {
                crate::fleet_key::ensure_online_keys(dir);
                AppState::init(backend, false).expect("state")
            }
            StorageBackend::Memory => AppState::init(backend, false)
                .expect("state")
                .with_placed_fleet_key(),
            other => AppState::init(other, false).expect("state"),
        };
        let app = crate::routes::build_router_with_security(
            state.clone(),
            None,
            ServerSecurityConfig {
                api_token: Some(CONSOLE_TOKEN.into()),
                operator_token: Some(OPERATOR_TOKEN.into()),
                ..Default::default()
            },
        );
        Self { state, app }
    }

    /// A key whose credential places machines in `org`, as a key issued there would. Issuing
    /// outside the default organisation is refused until packs are kept per organisation.
    async fn key_in(&self, org: &str, requires_approval: bool) -> String {
        let token = self.key(DEFAULT_TENANT, requires_approval, 5).await;
        let digest = self.state.enrolment_key_digest(&token);
        self.state
            .update_credentials(|credentials| {
                for entry in credentials.deployment_keys.values_mut() {
                    if entry.token_digest == digest {
                        entry.org_id = org.to_owned();
                    }
                }
                Ok(())
            })
            .expect("move the key");
        token
    }

    async fn key(&self, org: &str, requires_approval: bool, max_uses: u32) -> String {
        self.state
            .create_deployment_key(
                org,
                CreateDeploymentKeyRequest {
                    label: "Wave".into(),
                    wave: String::new(),
                    install_profile: Some(grdr_model::InstallProfile::Protected),
                    max_uses,
                    ttl_days: 1,
                    requires_approval,
                    readers: vec!["Security team".into()],
                },
            )
            .await
            .expect("key")
            .plaintext_token
            .clone()
    }

    async fn device_call(
        &self,
        device: &TestEndpoint,
        token: Option<&str>,
        leaving: bool,
    ) -> (StatusCode, Option<DeviceCheckinResponse>) {
        let mut report = device.report("laptop-7");
        report["leaving"] = json!(leaving);
        let path = if token.is_some() {
            ENROL_DEVICE_PATH
        } else {
            CHECKIN_PATH
        };
        let (status, body) = post(&self.app, device.request(path, &report, token)).await;
        let reply = (status == StatusCode::OK)
            .then(|| decode_checkin_reply(&serde_json::to_vec(&body).expect("json")).ok())
            .flatten();
        (status, reply)
    }

    async fn console(&self, method: &str, body: Value) -> (StatusCode, Value) {
        self.call_as(CONSOLE_TOKEN, method, body).await
    }

    async fn call_as(&self, bearer: &str, method: &str, body: Value) -> (StatusCode, Value) {
        let path = format!("{INVENTORY}/{method}");
        let auth_header = format!("Bearer {bearer}");
        let raw = body.to_string();
        let src = crate::confirm::test_support::pair_headers(&[
            ("content-type", "application/json"),
            ("authorization", &auth_header),
        ]);
        let confirm = crate::confirm::test_support::preview_confirm_headers(
            &self.app,
            axum::http::Method::POST,
            &path,
            &src,
            raw.as_bytes(),
        )
        .await;
        let mut builder = Request::post(path)
            .header(header::AUTHORIZATION, auth_header)
            .header(header::CONTENT_TYPE, "application/json")
            .header("connect-protocol-version", "1");
        for (k, v) in confirm {
            builder = builder.header(k, v);
        }
        let response = self
            .app
            .clone()
            .oneshot(builder.body(Body::from(raw)).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn rest_get(&self, path: &str) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::get(path)
                    .header(header::AUTHORIZATION, format!("Bearer {CONSOLE_TOKEN}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn verified_packs(&self) -> usize {
        let trusted = self.state.trusted_keys();
        self.state
            .inner
            .read()
            .await
            .packs
            .iter()
            .filter(|p| {
                grdr_model::verify_pack(p, &trusted) == grdr_model::SignatureStatus::Verified
            })
            .count()
    }
}

fn admission(reply: &DeviceCheckinResponse) -> DeviceAdmission {
    reply.enrolment.as_ref().expect("signed terms").admission
}

#[tokio::test]
async fn a_device_that_joins_with_an_approval_key_waits_until_an_administrator_admits_it() {
    let fleet = Fleet::new();
    let token = fleet.key(DEFAULT_TENANT, true, 5).await;
    let device = TestEndpoint::named(&fleet.state, "waiting");

    let (status, reply) = fleet.device_call(&device, Some(&token), false).await;
    assert_eq!(status, StatusCode::OK);
    let reply = reply.expect("signed reply");
    assert_eq!(admission(&reply), DeviceAdmission::Pending);
    assert!(reply.packs.is_empty() && reply.grants.is_empty());
    let terms = reply.enrolment.expect("terms");
    assert_eq!(terms.org_id, DEFAULT_TENANT);
    assert_eq!(terms.readers, vec!["Security team".to_owned()]);

    let (_, again) = fleet.device_call(&device, None, false).await;
    assert_eq!(admission(&again.expect("reply")), DeviceAdmission::Pending);

    let (status, listed) = fleet.console("ListDeviceAdmissions", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["admissions"][0]["deviceId"], json!(device.id));
    assert_eq!(listed["admissions"][0]["hostname"], json!("laptop-7"));

    let (status, approved) = fleet
        .console("ApproveDeviceAdmission", json!({ "deviceId": device.id }))
        .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    let (_, admitted) = fleet.device_call(&device, None, false).await;
    let admitted = admitted.expect("reply");
    assert_eq!(admission(&admitted), DeviceAdmission::Admitted);
    assert_eq!(admitted.packs.len(), fleet.verified_packs().await);

    let (_, listed) = fleet.console("ListDeviceAdmissions", json!({})).await;
    assert!(listed["admissions"].as_array().is_none_or(Vec::is_empty));
    let (status, _) = fleet
        .console("ApproveDeviceAdmission", json!({ "deviceId": device.id }))
        .await;
    assert_ne!(
        status,
        StatusCode::OK,
        "an admitted device is not approved twice"
    );
}

#[tokio::test]
async fn a_joined_device_appears_in_the_device_list_of_its_key_organisation() {
    let fleet = Fleet::new();
    let token = fleet.key(DEFAULT_TENANT, false, 5).await;
    let device = TestEndpoint::named(&fleet.state, "listed");
    let (status, reply) = fleet.device_call(&device, Some(&token), false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(admission(&reply.expect("reply")), DeviceAdmission::Admitted);
    let (status, devices) = fleet.console("ListDevices", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{devices}");
    assert!(
        devices["devices"]
            .as_array()
            .is_some_and(|all| all.iter().any(|d| d["id"] == json!(device.id))),
        "{devices}"
    );
    assert_eq!(
        fleet
            .state
            .endpoint_tenant(&device.id, None)
            .expect("tenant"),
        DEFAULT_TENANT
    );
}

#[tokio::test]
async fn a_key_issued_in_another_organisation_enrols_the_device_there() {
    let fleet = Fleet::new();
    let token = fleet.key_in("org-b", false).await;
    let device = TestEndpoint::named(&fleet.state, "org-b-device");
    assert_eq!(
        fleet
            .state
            .endpoint_tenant(&device.id, Some(&token))
            .expect("joining"),
        "org-b"
    );
    let reply = fleet
        .state
        .checkin_device(
            &device.endpoint_request_with_token(&fleet.state, &token),
            device_report(&device),
            jiff::Timestamp::now(),
        )
        .await
        .expect("enrolled");
    assert_eq!(reply.enrolment.expect("terms").org_id, "org-b");
    assert_eq!(
        fleet
            .state
            .endpoint_tenant(&device.id, None)
            .expect("enrolled"),
        "org-b"
    );
    let offer = fleet.state.enrolment_offer(&token).await.expect("offer");
    assert_eq!(offer.offer.org_id, "org-b");
}

#[tokio::test]
async fn enrolment_ignores_inventory_delta_and_never_merges_prior_inventory() {
    let fleet = Fleet::new();
    let org_a_token = fleet.key(DEFAULT_TENANT, false, 5).await;
    let org_b_token = fleet.key_in("org-b", false).await;
    let device = TestEndpoint::named(&fleet.state, "re-enrol-delta");

    let mut initial = device_report(&device);
    initial.agents.push(grdr_model::DiscoveredAgent {
        id: "agent-secret-a".to_owned(),
        name: "Secret Org A Agent".to_owned(),
        kind: "claude-code".to_owned(),
        config_path: "~/.claude".to_owned(),
        hook_installed: false,
        mcp_count: 0,
        assurance: grdr_model::AssuranceRecord {
            visibility: grdr_model::Visibility::Observed,
            control: grdr_model::ControlStrength::None,
            on_failure: grdr_model::OnFailure::Open,
            tamper: grdr_model::TamperGrade::User,
        },
        assurance_level: grdr_model::AssuranceLevel::Al1Observed,
        sponsor: None,
        detected_at: jiff::Timestamp::UNIX_EPOCH,
    });
    let prior_inv = grdr_model::Inventory {
        agents: initial.agents.clone(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
    };
    let prior_digest = prior_inv.index().expect("index").digest();

    let enrolled_a = fleet
        .state
        .checkin_device(
            &device.endpoint_request_with_token(&fleet.state, &org_a_token),
            initial,
            jiff::Timestamp::now(),
        )
        .await
        .expect("enrolled in org-a");
    assert_eq!(enrolled_a.device.agents.len(), 1);

    let (_, left) = fleet.device_call(&device, None, true).await;
    assert_eq!(admission(&left.expect("left")), DeviceAdmission::Released);

    let mut rejoin = device_report(&device);
    rejoin.inventory_delta = Some(grdr_model::InventoryDelta {
        removed_item_keys: Vec::new(),
        inventory_digest: prior_digest,
    });
    let enrolled_b = fleet
        .state
        .checkin_device(
            &device.endpoint_request_with_token(&fleet.state, &org_b_token),
            rejoin,
            jiff::Timestamp::now(),
        )
        .await
        .expect("enrolled in org-b");
    assert!(
        enrolled_b.device.agents.is_empty(),
        "enrolment must not merge delta onto prior org inventory"
    );
}

fn device_report(device: &TestEndpoint) -> grdr_model::DeviceCheckinRequest {
    grdr_model::DeviceCheckinRequest {
        device_id: Some(device.id.clone()),
        hostname: "org-b-host".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        install_profile: grdr_model::InstallProfile::Protected,
        daemon_version: "test".into(),
        hook_effective: true,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        user_id: None,
        user_display: None,
        device_public_key: Some(
            device
                .key
                .public_info_for(&grdr_model::KeyPurpose::DEVICE_REPORTED),
        ),
        last_refusal: None,
        leaving: false,
        inventory_delta: None,
        server_tls: None,
    }
}

#[tokio::test]
async fn the_store_holds_a_keyed_digest_never_the_enrolment_key() {
    let fleet = Fleet::new();
    let token = fleet.key(DEFAULT_TENANT, false, 5).await;
    let stored = serde_json::to_string(
        &fleet
            .state
            .kv
            .get::<Value>("device_credentials", DEFAULT_TENANT)
            .expect("read")
            .expect("credentials")
            .value,
    )
    .expect("json");
    assert!(!stored.contains(&token));
    assert!(!stored.contains(&grdr_crypto::sha256_hex(token.as_bytes())));
    assert!(stored.contains(&fleet.state.enrolment_key_digest(&token)));
}

#[tokio::test]
async fn a_wrong_or_revoked_key_is_refused() {
    let fleet = Fleet::new();
    let token = fleet.key(DEFAULT_TENANT, false, 5).await;
    let device = TestEndpoint::named(&fleet.state, "refused");
    let (status, _) = fleet
        .device_call(&device, Some("grdr_wk_wrong"), false)
        .await;
    assert_ne!(status, StatusCode::OK);
    assert!(fleet.state.enrolment_offer("grdr_wk_wrong").await.is_err());
    let id = fleet.state.deployment_keys(DEFAULT_TENANT).expect("keys")[0]
        .id
        .clone();
    fleet
        .state
        .revoke_deployment_credential(DEFAULT_TENANT, &id)
        .expect("revoke");
    let (status, _) = fleet.device_call(&device, Some(&token), false).await;
    assert_ne!(status, StatusCode::OK);
    assert!(fleet.state.enrolment_offer(&token).await.is_err());
}

#[tokio::test]
async fn concurrent_joins_never_exceed_the_key_quota() {
    let fleet = Fleet::new();
    let token = fleet.key(DEFAULT_TENANT, false, 1).await;
    let devices: Vec<TestEndpoint> = (0..4)
        .map(|n| TestEndpoint::named(&fleet.state, &format!("racer-{n}")))
        .collect();
    let calls = devices
        .iter()
        .map(|device| fleet.device_call(device, Some(&token), false));
    let results = futures_util::future::join_all(calls).await;
    let joined = results
        .iter()
        .filter(|(status, _)| *status == StatusCode::OK)
        .count();
    assert_eq!(joined, 1);
    assert_eq!(
        fleet.state.deployment_keys(DEFAULT_TENANT).expect("keys")[0].used_count,
        1
    );
}

#[tokio::test]
async fn leaving_releases_a_device_whatever_its_admission_and_audits_it() {
    let fleet = Fleet::new();
    let waiting_key = fleet.key(DEFAULT_TENANT, true, 5).await;
    let waiting = TestEndpoint::named(&fleet.state, "leaves-waiting");
    fleet.device_call(&waiting, Some(&waiting_key), false).await;
    let (_, left) = fleet.device_call(&waiting, None, true).await;
    assert_eq!(admission(&left.expect("reply")), DeviceAdmission::Released);

    let admitted_key = fleet.key(DEFAULT_TENANT, false, 5).await;
    let admitted = TestEndpoint::named(&fleet.state, "leaves-admitted");
    fleet
        .device_call(&admitted, Some(&admitted_key), false)
        .await;
    let (_, left) = fleet.device_call(&admitted, None, true).await;
    let left = left.expect("reply");
    assert_eq!(admission(&left), DeviceAdmission::Released);
    assert!(left.packs.is_empty());
    assert!(audited(&fleet, "device.left", &waiting).await);
    assert!(audited(&fleet, "device.left", &admitted).await);

    let (status, rejoined) = fleet
        .device_call(&admitted, Some(&admitted_key), false)
        .await;
    assert_eq!(status, StatusCode::OK, "a released device may join again");
    assert_eq!(
        admission(&rejoined.expect("reply")),
        DeviceAdmission::Admitted
    );
}

async fn ingest(fleet: &Fleet, device: &TestEndpoint) -> (StatusCode, String) {
    let request = device.request(INGEST_PATH, &json!({ "verdicts": [] }), None);
    let (status, body) = post(&fleet.app, request).await;
    (status, body.to_string())
}

#[tokio::test]
async fn a_waiting_or_released_device_writes_nothing_into_the_organisation() {
    let fleet = Fleet::new();
    let token = fleet.key(DEFAULT_TENANT, true, 5).await;
    let device = TestEndpoint::named(&fleet.state, "not-admitted");
    fleet.device_call(&device, Some(&token), false).await;

    let (status, body) = ingest(&fleet, &device).await;
    assert_ne!(status, StatusCode::OK);
    assert!(body.contains(CODE_ADMISSION_STATE), "{body}");

    fleet
        .console("ApproveDeviceAdmission", json!({ "deviceId": device.id }))
        .await;
    let (_, body) = ingest(&fleet, &device).await;
    assert!(!body.contains(CODE_ADMISSION_STATE), "{body}");

    let (status, _) = fleet
        .console("ReleaseDevice", json!({ "deviceId": device.id }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = ingest(&fleet, &device).await;
    assert_ne!(status, StatusCode::OK);
    assert!(body.contains(CODE_ADMISSION_STATE), "{body}");
    let rotation = device.request(ROTATE_DEVICE_KEY_PATH, &json!({}), None);
    let (status, body) = post(&fleet.app, rotation).await;
    assert_ne!(status, StatusCode::OK);
    assert!(body.to_string().contains(CODE_ADMISSION_STATE), "{body}");

    let (status, reply) = fleet.device_call(&device, None, false).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a released device still learns it was released"
    );
    assert_eq!(admission(&reply.expect("reply")), DeviceAdmission::Released);
}

#[tokio::test]
async fn the_console_cannot_approve_or_release_a_device_of_another_organisation() {
    let fleet = Fleet::new();
    let token = fleet.key_in("org-b", true).await;
    let device = TestEndpoint::named(&fleet.state, "org-b-waiting");
    let (status, _) = fleet.device_call(&device, Some(&token), false).await;
    assert_eq!(status, StatusCode::OK);

    let (_, listed) = fleet.console("ListDeviceAdmissions", json!({})).await;
    assert!(
        listed["admissions"].as_array().is_none_or(Vec::is_empty),
        "{listed}"
    );
    for method in ["ApproveDeviceAdmission", "ReleaseDevice"] {
        let (status, _) = fleet
            .console(method, json!({ "deviceId": device.id }))
            .await;
        assert_ne!(status, StatusCode::OK, "{method} crossed organisations");
    }
    assert!(
        fleet
            .state
            .approve_device_admission(DEFAULT_TENANT, &device.id, "admin")
            .await
            .is_err()
    );
    assert!(
        fleet
            .state
            .release_device(DEFAULT_TENANT, &device.id, "admin")
            .await
            .is_err()
    );
    let (_, devices) = fleet.console("ListDevices", json!({})).await;
    assert!(
        devices["devices"]
            .as_array()
            .is_none_or(|all| all.iter().all(|d| d["id"] != json!(device.id))),
        "a device of another organisation is listed: {devices}"
    );
    let waiting = fleet.state.waiting_devices("org-b").await.expect("org-b");
    assert_eq!(
        waiting.len(),
        1,
        "the device still waits in its own organisation"
    );
}

#[tokio::test]
async fn neither_a_device_nor_the_operator_realm_reaches_the_admission_queue() {
    let fleet = Fleet::new();
    let token = fleet.key(DEFAULT_TENANT, true, 5).await;
    let device = TestEndpoint::named(&fleet.state, "realm-probe");
    fleet.device_call(&device, Some(&token), false).await;

    for method in ADMISSION_METHODS {
        let body = json!({ "deviceId": device.id });
        let (status, _) = fleet.call_as(OPERATOR_TOKEN, method, body.clone()).await;
        assert_ne!(status, StatusCode::OK, "operator token reached {method}");
        let signed = device.request(&format!("{INVENTORY}/{method}"), &body, None);
        let (status, _) = post(&fleet.app, signed).await;
        assert_ne!(status, StatusCode::OK, "a device reached {method}");
    }
    for (plane, kind) in [
        (AuthPlane::Operator, PrincipalKind::Person),
        (AuthPlane::Device, PrincipalKind::Device),
    ] {
        let auth = AuthContext {
            principal_id: "probe".into(),
            tenant_id: DEFAULT_TENANT.into(),
            plane,
            kind,
            roles: Vec::new(),
            token_scopes: None,
            sponsor: None,
            confirmation: ConfirmAssertion::None,
        };
        assert!(require_tenant_console(&auth).is_err());
        assert!(require_device_administrator(&auth).is_err());
    }
    assert_eq!(
        fleet
            .state
            .waiting_devices(DEFAULT_TENANT)
            .await
            .expect("list")
            .len(),
        1
    );
}

#[tokio::test]
async fn a_device_never_acts_in_the_operator_realm() {
    let fleet = Fleet::new();
    let token = fleet.key_in(OPERATOR_TENANT, false).await;
    assert!(
        fleet
            .state
            .endpoint_tenant("any-device", Some(&token))
            .is_err()
    );
    let device = TestEndpoint::named(&fleet.state, "operator-probe");
    let (status, _) = fleet.device_call(&device, Some(&token), false).await;
    assert_ne!(status, StatusCode::OK);
    assert!(fleet.state.endpoint_tenant(&device.id, None).is_err());
}

fn break_audit(fleet: &Fleet) {
    fleet
        .state
        .kv
        .delete("server_state", "audit")
        .expect("clear audit");
    fleet
        .state
        .kv
        .put(
            "server_state",
            "audit",
            crate::store::kv::Expect::Any,
            &"corrupt-audit-payload",
        )
        .expect("corrupt audit");
}

async fn audited(fleet: &Fleet, kind: &str, device: &TestEndpoint) -> bool {
    fleet
        .state
        .inner
        .read()
        .await
        .audit
        .iter()
        .any(|entry| entry.kind == kind && entry.target == device.id)
}

#[tokio::test]
async fn an_admission_change_stands_only_with_its_audit_record() {
    let dir = std::env::temp_dir().join(format!("grdr-admission-audit-{}", uuid::Uuid::now_v7()));
    let fleet = Fleet::with_backend(StorageBackend::Disk(dir.clone()));
    let token = fleet.key(DEFAULT_TENANT, true, 5).await;
    let leaving = TestEndpoint::named(&fleet.state, "leaves-unaudited");
    let held = TestEndpoint::named(&fleet.state, "release-unaudited");
    fleet.device_call(&leaving, Some(&token), false).await;
    fleet.device_call(&held, Some(&token), false).await;
    let admitted_key = fleet.key(DEFAULT_TENANT, false, 5).await;
    let admitted = TestEndpoint::named(&fleet.state, "admitted-leaves-unaudited");
    fleet
        .device_call(&admitted, Some(&admitted_key), false)
        .await;

    break_audit(&fleet);
    let (status, _) = fleet.device_call(&leaving, None, true).await;
    assert_ne!(status, StatusCode::OK);
    let (status, _) = fleet.device_call(&admitted, None, true).await;
    assert_ne!(status, StatusCode::OK);
    let still = fleet
        .state
        .credentials()
        .expect("credentials")
        .devices
        .get(&admitted.id)
        .map(|device| device.admission);
    assert_eq!(
        still,
        Some(DeviceAdmission::Admitted),
        "an unaudited leave does not stand"
    );
    let (status, _) = fleet
        .console("ReleaseDevice", json!({ "deviceId": held.id }))
        .await;
    assert_ne!(status, StatusCode::OK);
    let waiting = fleet
        .state
        .waiting_devices(DEFAULT_TENANT)
        .await
        .expect("list");
    assert_eq!(waiting.len(), 2, "neither unaudited release stands");

    fleet
        .state
        .kv
        .delete("server_state", "audit")
        .expect("repair audit");
    let (_, left) = fleet.device_call(&leaving, None, true).await;
    assert_eq!(admission(&left.expect("reply")), DeviceAdmission::Released);
    assert!(audited(&fleet, "device.left", &leaving).await);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn replacing_the_fleet_key_keeps_every_outstanding_deployment_key() {
    let dir = std::env::temp_dir().join(format!("grdr-fleet-key-{}", uuid::Uuid::now_v7()));
    let token = Fleet::with_backend(StorageBackend::Disk(dir.clone()))
        .key(DEFAULT_TENANT, false, 5)
        .await;
    let kept = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("restart");
    assert!(
        kept.enrolment_offer(&token).await.is_ok(),
        "a restart keeps the key"
    );
    let deployment_id = kept.fleet_replies.deployment_id().to_owned();
    let old_fleet_id = kept.fleet_signer().expect("fleet key").key_id().to_owned();
    drop(kept);

    std::fs::remove_file(dir.join(grdr_server_config::state_layout::DEPLOYMENT_KEYS_FILE))
        .expect("drop the online key set");
    crate::fleet_key::place_online_keys(&dir, &deployment_id);
    let replaced = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("new fleet key");
    assert_ne!(
        replaced.fleet_signer().expect("fleet key").key_id(),
        old_fleet_id
    );
    assert!(
        replaced.enrolment_offer(&token).await.is_ok(),
        "the enrolment key digest does not depend on the fleet key"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_key_is_issued_only_in_the_default_organisation_until_packs_are_per_organisation() {
    let fleet = Fleet::new();
    for org in ["org-b", OPERATOR_TENANT] {
        let refused = fleet
            .state
            .create_deployment_key(
                org,
                CreateDeploymentKeyRequest {
                    label: "Wave".into(),
                    wave: String::new(),
                    install_profile: Some(grdr_model::InstallProfile::Protected),
                    max_uses: 5,
                    ttl_days: 1,
                    requires_approval: false,
                    readers: Vec::new(),
                },
            )
            .await;
        assert!(refused.is_err(), "{org}");
    }
    assert!(
        fleet
            .state
            .deployment_keys(DEFAULT_TENANT)
            .expect("keys")
            .is_empty()
    );
}

#[tokio::test]
async fn a_device_without_an_enrolment_is_listed_to_no_organisation() {
    let fleet = Fleet::new();
    let sample = AppState::init(StorageBackend::Memory, true)
        .expect("demo state")
        .devices_in(DEFAULT_TENANT)
        .await
        .expect("demo devices")
        .into_iter()
        .find(|d| !d.agents.is_empty() && !d.mcp_servers.is_empty() && !d.artifacts.is_empty())
        .expect("seeded sample device");
    let mut unenrolled = grdr_model::Device {
        id: "dev-unenrolled".into(),
        hostname: "unenrolled".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        install_profile: grdr_model::InstallProfile::Protected,
        daemon_version: "0.1.0".into(),
        online: true,
        hook_effective: true,
        agents: sample.agents,
        mcp_servers: sample.mcp_servers,
        artifacts: sample.artifacts,
        user_id: None,
        user_display: None,
        last_seen: jiff::Timestamp::UNIX_EPOCH,
        public_key: None,
        last_refusal: None,
    };
    for art in &mut unenrolled.artifacts {
        art.device_id = "dev-unenrolled".into();
        art.device_name = "unenrolled".into();
    }
    fleet.state.inner.write().await.devices.push(unenrolled);
    for org in [DEFAULT_TENANT, "org-b"] {
        assert!(
            fleet.state.devices_in(org).await.expect("list").is_empty(),
            "{org}"
        );
        assert!(
            fleet
                .state
                .agent_rows_in(org)
                .await
                .expect("agents")
                .is_empty(),
            "{org}"
        );
        assert!(
            fleet.state.mcp_rows_in(org).await.expect("mcps").is_empty(),
            "{org}"
        );
        assert!(
            fleet
                .state
                .artifacts_in(org)
                .await
                .expect("artifacts")
                .is_empty(),
            "{org}"
        );
    }
    for method in [
        "ListDevices",
        "ListAgents",
        "ListMcpServers",
        "ListArtifacts",
    ] {
        let (status, body) = fleet.console(method, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{method}: {body}");
        assert!(
            !body.to_string().contains("dev-unenrolled"),
            "{method} leaked unenrolled device: {body}"
        );
    }
    for path in [
        "/v1/devices",
        "/v1/agents",
        "/v1/mcp-servers",
        "/v1/artifacts",
    ] {
        let (status, body) = fleet.rest_get(path).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        assert!(
            !body.to_string().contains("dev-unenrolled"),
            "{path} leaked unenrolled device: {body}"
        );
    }
}

#[tokio::test]
async fn demo_seed_registers_default_org_credentials_without_leaking_to_other_orgs() {
    let demo = AppState::init(StorageBackend::Memory, true).expect("demo state");
    let default_devices = demo.devices_in(DEFAULT_TENANT).await.expect("default list");
    assert!(
        default_devices.len() >= 3,
        "demo seed must expose seeded devices to DEFAULT_TENANT (found {})",
        default_devices.len()
    );
    assert!(
        demo.devices_in("org-b")
            .await
            .expect("other list")
            .is_empty(),
        "demo-seeded devices must not appear in unrelated orgs"
    );
}

#[tokio::test]
async fn released_device_reenrols_with_key_quota_and_routine_checkin_skips_credential_writes() {
    let fleet = Fleet::new();
    let token_one = fleet.key(DEFAULT_TENANT, false, 1).await;
    let token_two = fleet.key(DEFAULT_TENANT, false, 2).await;
    let device = TestEndpoint::named(&fleet.state, "rejoin-server-dev");

    // 1. Initial join spends token_one (1/1).
    let (status, reply) = fleet.device_call(&device, Some(&token_one), false).await;
    assert_eq!(status, StatusCode::OK);
    let reply = reply.expect("reply");
    assert_eq!(
        reply.enrolment.expect("enrolment").admission,
        DeviceAdmission::Admitted
    );

    let ver_before = fleet
        .state
        .kv
        .get::<serde_json::Value>("device_credentials", DEFAULT_TENANT)
        .expect("kv get")
        .expect("credentials")
        .version;

    // 2. Routine check-in (leaving = false) must not rewrite device_credentials (H1).
    let (status, _) = fleet.device_call(&device, None, false).await;
    assert_eq!(status, StatusCode::OK);
    let ver_after = fleet
        .state
        .kv
        .get::<serde_json::Value>("device_credentials", DEFAULT_TENANT)
        .expect("kv get")
        .expect("credentials")
        .version;
    assert_eq!(
        ver_before, ver_after,
        "routine check-in must not rewrite device_credentials"
    );

    // 3. Releasing a device keeps it check-in reachable as Released, and re-enrolling spends token_two.
    fleet
        .state
        .release_device(DEFAULT_TENANT, &device.id, "admin")
        .await
        .expect("release");
    let (status, released_reply) = fleet.device_call(&device, None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        released_reply
            .expect("reply")
            .enrolment
            .expect("enrolment")
            .admission,
        DeviceAdmission::Released
    );
    // Repeat leaving check-in while already Released skips credential writes (H1).
    let ver_released = fleet
        .state
        .kv
        .get::<serde_json::Value>("device_credentials", DEFAULT_TENANT)
        .expect("kv get")
        .expect("credentials")
        .version;
    let (status, _) = fleet.device_call(&device, None, true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        fleet
            .state
            .kv
            .get::<serde_json::Value>("device_credentials", DEFAULT_TENANT)
            .expect("kv get")
            .expect("credentials")
            .version,
        ver_released
    );

    // Re-enrol via ENROL_DEVICE_PATH with token_two consumes 1 use and returns Admitted.
    let (status, rejoin_reply) = fleet.device_call(&device, Some(&token_two), false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        rejoin_reply
            .expect("reply")
            .enrolment
            .expect("enrolment")
            .admission,
        DeviceAdmission::Admitted
    );
    let keys = fleet.state.deployment_keys(DEFAULT_TENANT).expect("keys");
    let key_two = keys.iter().find(|k| k.max_uses == 2).expect("key two");
    assert_eq!(key_two.used_count, 1);

    // 4. Attempting ENROL_DEVICE_PATH while still Admitted (force-left case) fails closed without spending quota.
    let (status, _) = fleet.device_call(&device, Some(&token_two), false).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let key_two_after = fleet
        .state
        .deployment_keys(DEFAULT_TENANT)
        .expect("keys")
        .into_iter()
        .find(|k| k.max_uses == 2)
        .expect("key two");
    assert_eq!(key_two_after.used_count, 1);
}

#[tokio::test]
async fn cross_tenant_and_operator_realm_fail_on_keys_connect_mdm_and_device_credentials() {
    let mut state = AppState::init(StorageBackend::Memory, false)
        .expect("state")
        .with_placed_fleet_key();
    state.device_endpoint.origin = Some("https://fleet.example.test".into());
    let app = crate::routes::build_router_with_security(
        state.clone(),
        None,
        ServerSecurityConfig {
            api_token: Some(CONSOLE_TOKEN.into()),
            operator_token: Some(OPERATOR_TOKEN.into()),
            ..Default::default()
        },
    );
    let fleet = Fleet { state, app };

    // Create default-org key and org-b key + device in org-b.
    let created_default = fleet
        .state
        .create_deployment_key(
            DEFAULT_TENANT,
            CreateDeploymentKeyRequest {
                label: "Default Wave".into(),
                wave: String::new(),
                install_profile: Some(grdr_model::InstallProfile::Protected),
                max_uses: 5,
                ttl_days: 1,
                requires_approval: false,
                readers: vec!["ops".into()],
            },
        )
        .await
        .expect("default key");
    let token_org_b = fleet.key_in("org-b", false).await;
    let key_org_b_id = fleet.state.deployment_keys("org-b").expect("org-b keys")[0]
        .id
        .clone();
    let dev_org_b = TestEndpoint::named(&fleet.state, "dev-org-b-iso");
    let (status, _) = fleet
        .device_call(&dev_org_b, Some(&token_org_b), false)
        .await;
    assert_eq!(status, StatusCode::OK);
    let rep_kp = grdr_crypto::SigningKeypair::generate().expect("rep key");
    let rep_key =
        grdr_model::TrustedKeyInfo::device_key(rep_kp.key_id().to_owned(), rep_kp.public_key_b64());

    // 1. Cross-tenant store checks: DEFAULT_TENANT cannot view, revoke, render MDM, admit, revoke device, or allow re-enrolment for org-b.
    let default_cfg = fleet
        .state
        .connect_config(DEFAULT_TENANT)
        .await
        .expect("default cfg");
    assert!(
        default_cfg
            .deployment_keys
            .iter()
            .all(|k| k.id != key_org_b_id),
        "GetConnectConfig must not leak org-b keys to DEFAULT_TENANT"
    );
    assert!(
        fleet
            .state
            .deployment_keys(DEFAULT_TENANT)
            .expect("default keys")
            .iter()
            .all(|k| k.id != key_org_b_id)
    );
    assert!(
        fleet
            .state
            .revoke_deployment_key(DEFAULT_TENANT, &key_org_b_id)
            .await
            .is_err()
    );
    assert!(
        fleet
            .state
            .revoke_deployment_credential(DEFAULT_TENANT, &key_org_b_id)
            .is_err()
    );
    assert!(
        fleet
            .state
            .render_mdm_config(
                DEFAULT_TENANT,
                grdr_model::MdmRenderRequest {
                    format: grdr_model::MdmFormat::LinuxRepo,
                    deployment_key_id: Some(key_org_b_id.clone()),
                    include_browser_extension: false,
                    update_authority: String::new(),
                    enrolment_key: Some(token_org_b.clone()),
                }
            )
            .await
            .is_err()
    );
    assert!(
        fleet
            .state
            .render_mdm_config(
                DEFAULT_TENANT,
                grdr_model::MdmRenderRequest {
                    format: grdr_model::MdmFormat::LinuxRepo,
                    deployment_key_id: Some(created_default.key.id.clone()),
                    include_browser_extension: false,
                    update_authority: String::new(),
                    enrolment_key: Some(token_org_b.clone()),
                }
            )
            .await
            .is_err(),
        "mixing DEFAULT_TENANT key ID with org-b token must fail"
    );
    let admit_kp = grdr_crypto::SigningKeypair::generate().expect("admit kp");
    let admit_info = grdr_model::TrustedKeyInfo::device_key(
        admit_kp.key_id().to_owned(),
        admit_kp.public_key_b64(),
    );
    assert!(
        fleet
            .state
            .admit_endpoint(
                DEFAULT_TENANT,
                &key_org_b_id,
                "dev-cross-admit",
                &admit_info,
                |_| DeviceAdmission::Admitted
            )
            .is_err()
    );
    assert!(
        fleet
            .state
            .revoke_endpoint(DEFAULT_TENANT, &dev_org_b.id)
            .await
            .is_err()
    );
    assert!(
        fleet
            .state
            .allow_endpoint_reenrolment(DEFAULT_TENANT, &dev_org_b.id, &rep_key)
            .await
            .is_err()
    );

    // 2. OPERATOR_TENANT store checks: operator realm rejected on every endpoint.
    assert!(fleet.state.deployment_keys(OPERATOR_TENANT).is_err());
    assert!(fleet.state.connect_config(OPERATOR_TENANT).await.is_err());
    assert!(
        fleet
            .state
            .revoke_deployment_key(OPERATOR_TENANT, &created_default.key.id)
            .await
            .is_err()
    );
    assert!(
        fleet
            .state
            .render_mdm_config(
                OPERATOR_TENANT,
                grdr_model::MdmRenderRequest {
                    format: grdr_model::MdmFormat::LinuxRepo,
                    deployment_key_id: Some(created_default.key.id.clone()),
                    include_browser_extension: false,
                    update_authority: String::new(),
                    enrolment_key: Some(created_default.plaintext_token.clone()),
                }
            )
            .await
            .is_err()
    );
    assert!(
        fleet
            .state
            .admit_endpoint(
                OPERATOR_TENANT,
                &created_default.key.id,
                "dev-op-admit",
                &admit_info,
                |_| DeviceAdmission::Admitted
            )
            .is_err()
    );
    assert!(
        fleet
            .state
            .revoke_endpoint(OPERATOR_TENANT, &dev_org_b.id)
            .await
            .is_err()
    );
    assert!(
        fleet
            .state
            .allow_endpoint_reenrolment(OPERATOR_TENANT, &dev_org_b.id, &rep_key)
            .await
            .is_err()
    );

    // 3. Operator bearer token HTTP checks against Connect RPC and REST routes.
    for (method, body) in [
        ("GetConnectConfig", json!({})),
        (
            "CreateDeploymentKey",
            json!({
                "label": "OpWave",
                "installProfile": "protected",
                "maxUses": 1,
                "ttlDays": 1,
            }),
        ),
        (
            "RevokeDeploymentKey",
            json!({ "id": created_default.key.id }),
        ),
        (
            "RenderMdmConfig",
            json!({
                "format": "MDM_FORMAT_LINUX_REPO",
                "deploymentKeyId": created_default.key.id,
            }),
        ),
        ("RevokeDevice", json!({ "deviceId": dev_org_b.id })),
        (
            "AllowDeviceReenrolment",
            json!({
                "deviceId": dev_org_b.id,
                "replacementKey": {
                    "key_id": rep_key.key_id,
                    "public_key_b64": rep_key.public_key_b64,
                },
            }),
        ),
    ] {
        let (status, _) = fleet.call_as(OPERATOR_TOKEN, method, body).await;
        assert_ne!(status, StatusCode::OK, "operator token reached {method}");
    }
    for (http_method, path, body) in [
        (
            axum::http::Method::GET,
            "/v1/deployment-keys".to_owned(),
            Body::empty(),
        ),
        (
            axum::http::Method::GET,
            format!("/v1/deployment-keys/{}", created_default.key.id),
            Body::empty(),
        ),
        (
            axum::http::Method::POST,
            "/v1/deployment-keys".to_owned(),
            Body::from(
                json!({
                    "label": "OpRest",
                    "install_profile": "protected",
                    "max_uses": 1,
                    "ttl_days": 1,
                })
                .to_string(),
            ),
        ),
        (
            axum::http::Method::DELETE,
            format!("/v1/deployment-keys/{}", created_default.key.id),
            Body::empty(),
        ),
    ] {
        let resp = fleet
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(http_method.clone())
                    .uri(&path)
                    .header(header::AUTHORIZATION, format!("Bearer {OPERATOR_TOKEN}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-grdr-confirm", "confirmed")
                    .body(body)
                    .expect("rest req"),
            )
            .await
            .expect("rest resp");
        assert_ne!(
            resp.status(),
            StatusCode::OK,
            "operator token reached REST {http_method} {path}"
        );
    }
    // org-b key and org-b device credential stay intact after all rejected cross-tenant/operator attempts.
    let retained = fleet.state.deployment_keys("org-b").expect("org-b keys");
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].status, grdr_model::DeploymentKeyStatus::Active);
}

#[tokio::test]
async fn pending_and_released_checkins_never_receive_org_kill_switch_packs_or_grants() {
    use grdr_model::{
        ActionClass, ApprovalGrade, Grant, GrantScope, KillScope, KillSwitchState, Mode,
        PolicyPack, PolicyRule, RuleMatch,
    };
    use jiff::{SignedDuration, Timestamp};

    let fleet = Fleet::new();
    let now = Timestamp::now();
    let active_ks = KillSwitchState::Frozen {
        scope: KillScope::Organisation,
        target_id: "*".into(),
        reason: "org containment".into(),
        issued_at: now,
        expires_at: now.checked_add(SignedDuration::from_hours(1)).expect("exp"),
    };
    let approval_key = fleet.key(DEFAULT_TENANT, true, 5).await;
    let device = TestEndpoint::named(&fleet.state, "ks-isolation");
    let mut org_pack = PolicyPack {
        id: "pack-org-checkin".into(),
        name: "Org Pack".into(),
        description: String::new(),
        version: "1".into(),
        channel: "fleet".into(),
        rules: vec![PolicyRule {
            id: "org.rule.1".into(),
            title: "Org Rule".into(),
            description: String::new(),
            mode: Mode::Block,
            min_grade: ApprovalGrade::G1,
            enabled: true,
            locked: true,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::FileRead],
                target_prefixes: Vec::new(),
                target_contains: vec!["/etc/shadow".into()],
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "blocked by org".into(),
            cedar: None,
        }],
        declared_reads: Default::default(),
        key_id: None,
        signature: None,
    };
    fleet
        .state
        .signing_key
        .sign_pack(&mut org_pack)
        .expect("sign org pack");
    let mut grant = Grant {
        grant_id: "gr-org-1".into(),
        rule_id: "essentials.credential-stores".into(),
        session_id: "sess-1".into(),
        device_id: device.id.clone(),
        action_class: ActionClass::FileRead,
        target_pattern: "/tmp/ok".into(),
        scope: GrantScope::OneHour,
        grade: ApprovalGrade::G1,
        granted_at: now,
        expires_at: Some(now.checked_add(SignedDuration::from_hours(1)).expect("exp")),
        remaining_uses: None,
        note: "org grant".into(),
        key_id: None,
        signature: None,
    };
    fleet
        .state
        .signing_key
        .sign_grant(&mut grant)
        .expect("sign org grant");
    {
        let mut guard = fleet.state.inner.write().await;
        guard.packs.push(org_pack);
        guard.kill_switch = active_ks.clone();
        guard.grants.push(grant);
    }

    // 1. Pending device must receive Inactive kill switch, no packs, no grants.
    let (status, pending_reply) = fleet.device_call(&device, Some(&approval_key), false).await;
    assert_eq!(status, StatusCode::OK);
    let pending_reply = pending_reply.expect("pending reply");
    assert_eq!(admission(&pending_reply), DeviceAdmission::Pending);
    assert!(pending_reply.packs.is_empty());
    assert!(pending_reply.grants.is_empty());
    assert_eq!(pending_reply.kill_switch, KillSwitchState::Inactive);

    // 2. Approving the device delivers org packs, org grants, and the active org kill switch.
    let (status, _) = fleet
        .console("ApproveDeviceAdmission", json!({ "deviceId": device.id }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, admitted_reply) = fleet.device_call(&device, None, false).await;
    assert_eq!(status, StatusCode::OK);
    let admitted_reply = admitted_reply.expect("admitted reply");
    assert_eq!(admission(&admitted_reply), DeviceAdmission::Admitted);
    assert!(!admitted_reply.packs.is_empty());
    assert_eq!(admitted_reply.grants.len(), 1);
    assert_eq!(admitted_reply.kill_switch, active_ks);

    // 3. Releasing via admin ReleaseDevice stops org kill switch, packs, and grants.
    let (status, _) = fleet
        .console("ReleaseDevice", json!({ "deviceId": device.id }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, released_reply) = fleet.device_call(&device, None, false).await;
    assert_eq!(status, StatusCode::OK);
    let released_reply = released_reply.expect("released reply");
    assert_eq!(admission(&released_reply), DeviceAdmission::Released);
    assert!(released_reply.packs.is_empty());
    assert!(released_reply.grants.is_empty());
    assert_eq!(released_reply.kill_switch, KillSwitchState::Inactive);

    // 4. Killed org kill switch must also not reach a leaving (Released) device.
    let open_key = fleet.key(DEFAULT_TENANT, false, 5).await;
    let leaver = TestEndpoint::named(&fleet.state, "ks-leave-killed");
    let (status, _) = fleet.device_call(&leaver, Some(&open_key), false).await;
    assert_eq!(status, StatusCode::OK);
    fleet.state.inner.write().await.kill_switch = KillSwitchState::Killed {
        scope: KillScope::Organisation,
        target_id: "*".into(),
        reason: "org lock".into(),
        issued_at: now,
    };
    let (status, leave_reply) = fleet.device_call(&leaver, None, true).await;
    assert_eq!(status, StatusCode::OK);
    let leave_reply = leave_reply.expect("leave reply");
    assert_eq!(admission(&leave_reply), DeviceAdmission::Released);
    assert!(leave_reply.packs.is_empty());
    assert!(leave_reply.grants.is_empty());
    assert_eq!(leave_reply.kill_switch, KillSwitchState::Inactive);
}

#[tokio::test]
async fn revoked_or_reenrolment_allowed_pending_devices_leave_waiting_queue_and_refuse_approval() {
    let fleet = Fleet::new();
    let approval_key = fleet.key(DEFAULT_TENANT, true, 5).await;
    let device = TestEndpoint::named(&fleet.state, "pending-revoked");

    let (status, reply) = fleet.device_call(&device, Some(&approval_key), false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(admission(&reply.expect("reply")), DeviceAdmission::Pending);
    assert_eq!(
        fleet
            .state
            .waiting_devices(DEFAULT_TENANT)
            .await
            .expect("waiting")
            .len(),
        1
    );

    // Revoking a Pending device removes it from the waiting queue and blocks approval.
    let (status, _) = fleet
        .console("RevokeDevice", json!({ "deviceId": device.id }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, listed) = fleet.console("ListDeviceAdmissions", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(listed["admissions"].as_array().is_none_or(Vec::is_empty));
    assert!(
        fleet
            .state
            .waiting_devices(DEFAULT_TENANT)
            .await
            .expect("waiting")
            .is_empty()
    );
    let (status, _) = fleet
        .console("ApproveDeviceAdmission", json!({ "deviceId": device.id }))
        .await;
    assert_ne!(status, StatusCode::OK);
    assert!(
        fleet
            .state
            .approve_device_admission(DEFAULT_TENANT, &device.id, "admin")
            .await
            .is_err()
    );
    assert_eq!(
        fleet
            .state
            .credentials()
            .expect("creds")
            .devices
            .get(&device.id)
            .map(|d| d.admission),
        Some(DeviceAdmission::Pending),
        "revoked device must remain Pending, never Admitted"
    );

    // AllowDeviceReenrolment also keeps it out of waiting_devices and refuses approval.
    let rep_kp = grdr_crypto::SigningKeypair::generate().expect("replacement key");
    let (status, _) = fleet
        .console(
            "AllowDeviceReenrolment",
            json!({
                "deviceId": device.id,
                "replacementKey": {
                    "keyId": rep_kp.key_id(),
                    "publicKeyB64": rep_kp.public_key_b64(),
                    "purposes": ["KEY_PURPOSE_RECEIPT"],
                }
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        fleet
            .state
            .waiting_devices(DEFAULT_TENANT)
            .await
            .expect("waiting")
            .is_empty()
    );
    let (status, _) = fleet
        .console("ApproveDeviceAdmission", json!({ "deviceId": device.id }))
        .await;
    assert_ne!(status, StatusCode::OK);

    // Once re-enrolled with the replacement key, it becomes Active + Pending again and can be approved.
    let replacement_dev = TestEndpoint::with_key(&fleet.state, rep_kp, device.id.clone());
    let (status, reply) = fleet
        .device_call(&replacement_dev, Some(&approval_key), false)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(admission(&reply.expect("reply")), DeviceAdmission::Pending);
    assert_eq!(
        fleet
            .state
            .waiting_devices(DEFAULT_TENANT)
            .await
            .expect("waiting")
            .len(),
        1
    );
    let (status, _) = fleet
        .console("ApproveDeviceAdmission", json!({ "deviceId": device.id }))
        .await;
    assert_eq!(status, StatusCode::OK);
}

fn private_artifact(name: &str, path: &str) -> grdr_model::ArtifactEntry {
    grdr_model::ArtifactEntry {
        id: format!("art_skl_usr_{name}"),
        name: name.into(),
        kind: grdr_model::ArtifactKind::Skill,
        kind_other: None,
        scope: grdr_model::ArtifactScope::User,
        source_agent: "Claude Code".into(),
        source_agents: Vec::new(),
        path: path.into(),
        content_digest: "0".repeat(64),
        file_count: 1,
        total_bytes: 10,
        usage_count: 0,
        pinned: false,
        risk_signals: Vec::new(),
        device_id: "dev".into(),
        device_name: "laptop-7".into(),
        user_id: None,
        detected_at: jiff::Timestamp::now(),
    }
}

async fn audit_count(fleet: &Fleet, kind: &str, device: &TestEndpoint) -> usize {
    fleet
        .state
        .inner
        .read()
        .await
        .audit
        .iter()
        .filter(|entry| entry.kind == kind && entry.target == device.id)
        .count()
}

#[tokio::test]
async fn a_check_in_with_an_absolute_home_path_is_stored_without_that_field_and_audited_once() {
    let fleet = Fleet::new();
    let token = fleet.key(DEFAULT_TENANT, false, 5).await;
    let device = TestEndpoint::named(&fleet.state, "canary-device");
    let mut report = device_report(&device);
    report.artifacts = vec![
        private_artifact("deploy", r"C:/Users/canary-account/.claude/skills/deploy"),
        private_artifact("review", "$HOME/.claude/skills/review"),
    ];
    report.artifacts[1].user_id = Some("canary-account".into());
    report.mcp_servers = vec![grdr_model::McpServerEntry {
        name: "github".into(),
        transport: "stdio".into(),
        command: "npx".into(),
        source_agent: "Claude Code".into(),
        source_agents: Vec::new(),
        config_path: "/home/canary-account/.claude.json".into(),
        pinned: false,
    }];

    let reply = fleet
        .state
        .checkin_device(
            &device.endpoint_request_with_token(&fleet.state, &token),
            report.clone(),
            jiff::Timestamp::now(),
        )
        .await
        .expect("a bad field does not refuse the check-in");

    assert_eq!(reply.device.artifacts.len(), 2);
    assert_eq!(reply.device.artifacts[0].path, "");
    assert_eq!(
        reply.device.artifacts[1].path,
        "$HOME/.claude/skills/review"
    );
    assert_eq!(reply.device.artifacts[1].user_id, None);
    assert_eq!(reply.device.mcp_servers[0].config_path, "");
    for method in ["ListDevices", "ListArtifacts", "ListMcpServers"] {
        let (status, body) = fleet.console(method, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{method}: {body}");
        assert!(
            !body.to_string().contains("canary-account"),
            "{method}: {body}"
        );
    }
    assert_eq!(
        audit_count(&fleet, "device.inventory_withheld", &device).await,
        1
    );

    let routine = device.endpoint_request(&fleet.state, CHECKIN_PATH, b"{}");
    fleet
        .state
        .checkin_device(&routine, report.clone(), jiff::Timestamp::now())
        .await
        .expect("routine check-in");
    assert_eq!(
        audit_count(&fleet, "device.inventory_withheld", &device).await,
        1,
        "the same left-out fields are not audited twice"
    );

    report.artifacts[0].path = "$HOME/.claude/skills/deploy".into();
    report.artifacts[1].user_id = None;
    report.mcp_servers[0].config_path = "$HOME/.claude.json".into();
    fleet
        .state
        .checkin_device(&routine, report, jiff::Timestamp::now())
        .await
        .expect("clean check-in");
    assert_eq!(
        audit_count(&fleet, "device.inventory_withheld", &device).await,
        2,
        "the change back to a full report is audited"
    );
}

fn inventory_agent(id: &str) -> grdr_model::DiscoveredAgent {
    grdr_model::DiscoveredAgent {
        id: id.to_owned(),
        name: id.to_owned(),
        kind: id.to_owned(),
        config_path: format!("~/.{id}"),
        hook_installed: false,
        mcp_count: 0,
        assurance: grdr_model::AssuranceRecord {
            visibility: grdr_model::Visibility::Observed,
            control: grdr_model::ControlStrength::None,
            on_failure: grdr_model::OnFailure::Open,
            tamper: grdr_model::TamperGrade::User,
        },
        assurance_level: grdr_model::AssuranceLevel::Al1Observed,
        sponsor: None,
        detected_at: jiff::Timestamp::from_second(1_700_000_000).expect("timestamp"),
    }
}

fn agents_json(agents: &[grdr_model::DiscoveredAgent]) -> Vec<Value> {
    agents
        .iter()
        .map(|agent| {
            serde_json::to_value(grdr_model::proto_conv::agent_to_proto(agent)).expect("json")
        })
        .collect()
}

fn digest_of(agents: &[grdr_model::DiscoveredAgent]) -> String {
    grdr_model::Inventory {
        agents: agents.to_vec(),
        ..grdr_model::Inventory::default()
    }
    .index()
    .expect("index")
    .digest()
}

async fn held_agent_ids(fleet: &Fleet, device: &TestEndpoint, report: Value) -> Vec<String> {
    let (status, body) = post(&fleet.app, device.request(CHECKIN_PATH, &report, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let reply = decode_checkin_reply(&serde_json::to_vec(&body).expect("json")).expect("reply");
    let mut ids: Vec<String> = reply.device.agents.into_iter().map(|a| a.id).collect();
    ids.sort();
    ids
}

#[tokio::test]
async fn a_delta_check_in_changes_only_what_it_names_and_a_wrong_digest_changes_nothing() {
    let fleet = Fleet::new();
    let token = fleet.key(DEFAULT_TENANT, false, 5).await;
    let device = TestEndpoint::named(&fleet.state, "delta-dev");
    let (a, b, c) = (
        inventory_agent("a"),
        inventory_agent("b"),
        inventory_agent("c"),
    );

    let mut join = device.report("delta-host");
    join["agents"] = Value::Array(agents_json(&[a.clone(), b.clone()]));
    let (status, _) = post(
        &fleet.app,
        device.request(ENROL_DEVICE_PATH, &join, Some(&token)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let mut unchanged = device.report("delta-host");
    unchanged["inventoryDelta"] = json!({
        "removedItemKeys": [],
        "inventoryDigest": digest_of(&[a.clone(), b.clone()]),
    });
    assert_eq!(
        held_agent_ids(&fleet, &device, unchanged).await,
        ["a", "b"],
        "an unchanged rescan carries no bodies and keeps the held inventory"
    );

    let (changed_items, delta) = grdr_model::Inventory {
        agents: vec![a.clone(), c.clone()],
        ..grdr_model::Inventory::default()
    }
    .delta_against(
        &grdr_model::Inventory {
            agents: vec![a.clone(), b.clone()],
            ..grdr_model::Inventory::default()
        }
        .index()
        .expect("index"),
    )
    .expect("delta");
    assert_eq!(changed_items.agents.len(), 1);
    assert_eq!(delta.removed_item_keys.len(), 1);
    let mut as_the_daemon_sends_it = device_report(&device);
    as_the_daemon_sends_it.agents = changed_items.agents;
    as_the_daemon_sends_it.inventory_delta = Some(delta);
    let changed = serde_json::to_value(&as_the_daemon_sends_it).expect("model json");
    assert_eq!(held_agent_ids(&fleet, &device, changed).await, ["a", "c"]);

    let mut forged = device.report("delta-host");
    forged["agents"] = Value::Array(agents_json(&[b]));
    forged["inventoryDelta"] = json!({
        "removedItemKeys": [],
        "inventoryDigest": digest_of(&[inventory_agent("zzz")]),
    });
    assert_eq!(
        held_agent_ids(&fleet, &device, forged).await,
        ["a", "c"],
        "a merge that does not reach the reported digest is refused and the held inventory stays"
    );

    let mut full = device.report("delta-host");
    full["agents"] = Value::Array(agents_json(&[a]));
    assert_eq!(
        held_agent_ids(&fleet, &device, full).await,
        ["a"],
        "a check-in without a delta replaces the inventory"
    );
}

impl Fleet {
    async fn publish_org_intel(&self, id: &str) {
        let sample =
            include_str!("../../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json");
        let expires_at = jiff::Timestamp::now()
            .checked_add(jiff::SignedDuration::from_secs(3600))
            .expect("expiry");
        self.state
            .upsert_org_intel_pack(
                DEFAULT_TENANT,
                "acc-admin",
                crate::store::org_intel_ops::UpsertOrgIntelPackInput::Draft {
                    id: id.into(),
                    version: 1,
                    expires_at,
                    mode: grdr_model::Mode::Ask,
                    pack: sample.to_owned(),
                },
                jiff::Timestamp::now(),
            )
            .await
            .expect("org intel pack");
    }
}

#[tokio::test]
async fn organisation_intel_follows_the_enrolment_lifecycle() {
    let fleet = Fleet::new();
    fleet.publish_org_intel("org.lifecycle").await;
    let token = fleet.key(DEFAULT_TENANT, true, 5).await;
    let device = TestEndpoint::named(&fleet.state, "intel-lifecycle");

    let (_, waiting) = fleet.device_call(&device, Some(&token), false).await;
    let waiting = waiting.expect("reply");
    assert_eq!(admission(&waiting), DeviceAdmission::Pending);
    assert!(waiting.org_intel_packs.is_empty());

    let (status, _) = fleet
        .console("ApproveDeviceAdmission", json!({ "deviceId": device.id }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, admitted) = fleet.device_call(&device, None, false).await;
    let admitted = admitted.expect("reply");
    assert_eq!(admission(&admitted), DeviceAdmission::Admitted);
    assert_eq!(admitted.org_intel_packs.len(), 1);

    let (_, left) = fleet.device_call(&device, None, true).await;
    let left = left.expect("reply");
    assert_eq!(admission(&left), DeviceAdmission::Released);
    assert!(left.org_intel_packs.is_empty());
}

#[tokio::test]
async fn an_organisation_intel_store_fault_does_not_block_the_check_in() {
    let fleet = Fleet::new();
    fleet.publish_org_intel("org.fault").await;
    let org = grdr_ports::OrgId::new(DEFAULT_TENANT).expect("org");
    {
        let _gate = fleet.state.kv.lock().await;
        fleet
            .state
            .kv
            .for_org(&org)
            .expect("view")
            .put(
                "org_intel",
                &crate::store::org_intel_store::org_watermarks_key(&org),
                crate::store::kv::Expect::Any,
                &"corrupt-seal".to_owned(),
            )
            .expect("corrupt the watermark row");
    }
    let token = fleet.key(DEFAULT_TENANT, false, 5).await;
    let device = TestEndpoint::named(&fleet.state, "intel-fault");
    let (status, reply) = fleet.device_call(&device, Some(&token), false).await;
    assert_eq!(status, StatusCode::OK);
    let reply = reply.expect("reply");
    assert_eq!(admission(&reply), DeviceAdmission::Admitted);
    assert!(reply.org_intel_packs.is_empty());
}
