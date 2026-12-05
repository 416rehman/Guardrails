// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use grdr_model::enrolment::DeviceAdmission;
use grdr_model::{CreateDeploymentKeyRequest, DeviceCheckinResponse, SigningKeypairExt as _};
use grdr_wire::checkin_reply::decode_checkin_reply;
use grdr_wire::device_request::{CHECKIN_PATH, ENROL_DEVICE_PATH};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::auth::{DEFAULT_TENANT, ServerSecurityConfig};
use crate::device_auth_tests::{TestEndpoint, post};
use crate::store::{AppState, StorageBackend};

const CONSOLE_TOKEN: &str = "admission-console-token";
const INVENTORY: &str = "/grdr.api.inventory.v1alpha1.InventoryService";

struct Fleet {
    state: AppState,
    app: Router,
}

impl Fleet {
    fn new() -> Self {
        let state = AppState::init(StorageBackend::Memory, false).expect("state");
        let app = crate::routes::build_router_with_security(
            state.clone(),
            None,
            ServerSecurityConfig {
                api_token: Some(CONSOLE_TOKEN.into()),
                ..Default::default()
            },
        );
        Self { state, app }
    }

    async fn key(&self, org: &str, requires_approval: bool, max_uses: u32) -> String {
        self.state
            .create_deployment_key(
                org,
                CreateDeploymentKeyRequest {
                    label: "Wave".into(),
                    wave: String::new(),
                    install_profile: "protected".into(),
                    max_uses,
                    ttl_days: 1,
                    requires_approval,
                    readers: vec!["Security team".into()],
                },
            )
            .await
            .expect("key")
            .plaintext_token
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
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(format!("{INVENTORY}/{method}"))
                    .header(header::AUTHORIZATION, format!("Bearer {CONSOLE_TOKEN}"))
                    .header("x-grdr-confirm", "confirmed")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("connect-protocol-version", "1")
                    .body(Body::from(body.to_string()))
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
    let token = fleet.key("org-b", false, 5).await;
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
    let id = fleet.state.deployment_keys().expect("keys")[0].id.clone();
    fleet
        .state
        .revoke_deployment_credential(&id)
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
        fleet.state.deployment_keys().expect("keys")[0].used_count,
        1
    );
}

#[tokio::test]
async fn leaving_releases_a_waiting_device_but_an_admitted_one_needs_an_administrator() {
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
    let (_, asked) = fleet.device_call(&admitted, None, true).await;
    assert_eq!(admission(&asked.expect("reply")), DeviceAdmission::Admitted);

    let (status, _) = fleet
        .console("ReleaseDevice", json!({ "deviceId": admitted.id }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, released) = fleet.device_call(&admitted, None, true).await;
    let released = released.expect("reply");
    assert_eq!(admission(&released), DeviceAdmission::Released);
    assert!(released.packs.is_empty());

    let (status, rejoined) = fleet
        .device_call(&admitted, Some(&admitted_key), false)
        .await;
    assert_eq!(status, StatusCode::OK, "a released device may join again");
    assert_eq!(
        admission(&rejoined.expect("reply")),
        DeviceAdmission::Admitted
    );
}
