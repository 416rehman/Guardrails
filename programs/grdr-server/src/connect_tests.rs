// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use grdr_proto::buffa::Message as _;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tower::ServiceExt as _;

use grdr_model::proto_conv::{
    action_class_to_proto, browser_dlp_to_proto, grant_scope_to_proto, identity_mode_to_proto,
    key_to_proto, mdm_format_to_proto, mode_to_proto, signed_org_intel_pack_to_proto,
};
use grdr_model::{
    BrowserDlpClass, GrantScope, IdentityMode, KeyPurpose, MdmFormat, Mode, SigningKeypairExt as _,
};
use grdr_ports::ProfileKind;
use grdr_proto::api::activity::{
    GetQueryEntitiesResponse, GetQuerySchemaResponse, GetQueryUserIntentResponse,
    GetSessionRequest, GetSessionResponse, ListSessionsRequest, SampleQueryRequest,
    SampleQueryResponse,
};
use grdr_proto::api::inventory::{
    CheckIntegrationReadinessRequest, CheckIntegrationReadinessResponse,
    CreateDeploymentKeyRequest, CreateDeploymentKeyResponse, DeviceCheckinRequest,
    GetConnectConfigResponse, ListDevicesRequest, ListDevicesResponse, RenderMdmConfigRequest,
    RenderMdmConfigResponse, RevokeDeploymentKeyRequest, RevokeDeploymentKeyResponse,
};
use grdr_proto::api::overview::{
    ExportAuditJsonlResponse, ExportOcsfResponse, GetHealthResponse, GetOverviewResponse,
    ListKeysResponse,
};
use grdr_proto::api::policy::{
    CreateRuleRequest, CreateRuleResponse, DeleteOrgIntelPackRequest, DeleteRuleRequest,
    ListBrowserPoliciesResponse, ListOrgIntelPacksResponse, ListPacksResponse,
    RegisterOrgIntelKeyRequest, RegisterOrgIntelKeyResponse, ReplayRuleRequest, ReplayRuleResponse,
    UpdateBrowserPolicyRequest, UpdateBrowserPolicyResponse, UpdateRuleModeRequest,
    UpdateRuleModeResponse, UpdateRuleRequest, UpsertOrgIntelPackRequest,
    UpsertOrgIntelPackResponse,
};
use grdr_proto::api::response::{
    DecideApprovalRequest, DecideApprovalResponse, ListApprovalsRequest, ListApprovalsResponse,
    ListIncidentsRequest, ListIncidentsResponse, SetKillSwitchRequest, SetKillSwitchResponse,
};
use grdr_proto::api::tenancy::{
    GetUserRequest, GetUserResponse, ListUsersRequest, ListUsersResponse,
    UpdatePrivacyConfigRequest,
};
use grdr_proto::api::verdict::{
    EvaluateBrowserRequest, EvaluateBrowserResponse, EvaluateRequest, EvaluateResponse,
    IngestBatchRequest,
};
use grdr_proto::common::{
    ActionAttempt, ActionClass, ApprovalStatus, DeploymentKeyStatus, DiscoveredAgent, KillAction,
    KillScope, KillState, RuleMatch, SecondaryAction, Verdict,
};

use crate::auth::ServerSecurityConfig;
use crate::routes;
use crate::store::{AppState, BackendTrust, StorageBackend, validate_backend_endpoints};

async fn rpc_post_json<Req: Serialize, Resp: DeserializeOwned>(
    app: &Router,
    path: &str,
    req: &Req,
) -> (StatusCode, Resp) {
    let body_bytes = serde_json::to_vec(req).unwrap();
    let src = crate::confirm::test_support::pair_headers(&[
        ("authorization", "Bearer test-console-token"),
        ("content-type", "application/json"),
        ("connect-protocol-version", "1"),
    ]);
    let confirm = crate::confirm::test_support::preview_confirm_headers(
        app,
        axum::http::Method::POST,
        path,
        &src,
        &body_bytes,
    )
    .await;
    let mut builder = Request::post(path)
        .header(header::AUTHORIZATION, "Bearer test-console-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1");
    for (k, v) in confirm {
        builder = builder.header(k, v);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(body_bytes)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let parsed: Resp = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "decode {path} status={status}: {e}: {}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, parsed)
}

async fn rpc_post_raw<Req: Serialize>(
    app: &Router,
    path: &str,
    req: &Req,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let body_bytes = serde_json::to_vec(req).unwrap();
    let src = crate::confirm::test_support::pair_headers(&[
        ("authorization", "Bearer test-console-token"),
        ("content-type", "application/json"),
        ("connect-protocol-version", "1"),
    ]);
    let confirm = crate::confirm::test_support::preview_confirm_headers(
        app,
        axum::http::Method::POST,
        path,
        &src,
        &body_bytes,
    )
    .await;
    let mut builder = Request::post(path)
        .header(header::AUTHORIZATION, "Bearer test-console-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1");
    for (k, v) in confirm {
        builder = builder.header(k, v);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(body_bytes)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (status, headers, val)
}

#[tokio::test]
async fn connect_unary_json_proto_get_etag_and_error_envelope() {
    let state = AppState::init(StorageBackend::Memory, true)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);

    // Connect GET health
    let health_resp = app
        .clone()
        .oneshot(
            Request::get("/grdr.api.overview.v1alpha1.OverviewService/GetHealth?encoding=json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    assert!(health_resp.headers().contains_key("grdr-request-id"));
    let health_bytes = axum::body::to_bytes(health_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let health: GetHealthResponse = serde_json::from_slice(&health_bytes).unwrap();
    assert!(!health.version.is_empty());

    // Connect GET Overview with ETag + If-None-Match -> 304 Not Modified
    let ov_resp = app
        .clone()
        .oneshot(
            Request::get("/grdr.api.overview.v1alpha1.OverviewService/GetOverview?encoding=json")
                .header(header::AUTHORIZATION, "Bearer test-console-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ov_resp.status(), StatusCode::OK);
    let etag = ov_resp
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let ov_bytes = axum::body::to_bytes(ov_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let ov: GetOverviewResponse = serde_json::from_slice(&ov_bytes).unwrap();
    assert!(ov.total_devices > 0);

    let not_mod = app
        .clone()
        .oneshot(
            Request::get("/grdr.api.overview.v1alpha1.OverviewService/GetOverview?encoding=json")
                .header(header::AUTHORIZATION, "Bearer test-console-token")
                .header(header::IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);

    for host in ["proto-a", "proto-b"] {
        let ep = crate::device_auth_tests::TestEndpoint::named(&state, host);
        ep.enrol(&app, &state, host).await;
    }

    // Connect binary Protobuf wire encoding (application/proto)
    let list_req = ListDevicesRequest {
        page_size: 2,
        page_token: String::new(),
        filter: String::new(),
        order_by: "hostname asc".into(),
        ..Default::default()
    };
    let proto_resp = app
        .clone()
        .oneshot(
            Request::post("/grdr.api.inventory.v1alpha1.InventoryService/ListDevices")
                .header(header::AUTHORIZATION, "Bearer test-console-token")
                .header(header::CONTENT_TYPE, "application/proto")
                .header("connect-protocol-version", "1")
                .body(Body::from(list_req.encode_to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(proto_resp.status(), StatusCode::OK);
    assert_eq!(
        proto_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap(),
        "application/proto"
    );
    let proto_bytes = axum::body::to_bytes(proto_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let decoded = ListDevicesResponse::decode_from_slice(proto_bytes.as_ref()).unwrap();
    assert_eq!(decoded.devices.len(), 2);
    assert!(decoded.page_info.into_option().unwrap().total_size_estimate >= 2);
}

#[tokio::test]
async fn ingest_trace_uses_device_evidence_instead_of_declared_provenance() {
    use grdr_model::proto_conv::{attempt_to_proto, receipt_to_proto};
    use grdr_model::{
        ActionAttempt, ControlPoint, KillSwitchState, SigningKeypairExt as _,
        receipt_target_fingerprint,
    };
    use grdr_proto::api::verdict::IngestBatchResponse;
    use grdr_proto::common::ProvenanceSource;
    use serde_json::json;

    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let endpoint = crate::device_auth_tests::TestEndpoint::named(&state, "trace-origin");
    endpoint.enrol(&app, &state, "trace-endpoint").await;
    let ingest = |body: serde_json::Value| {
        endpoint.request(grdr_wire::device_request::INGEST_PATH, &body, None)
    };
    let mut receipts = Vec::new();
    let mut late_receipt = None;
    let mut unsigned_receipt = None;
    let mut attempts = Vec::new();
    let now = jiff::Timestamp::now();
    for (id, declared) in [
        ("missing", None),
        ("claimed", Some(json!("PROVENANCE_SOURCE_CLAIMED"))),
        ("unsigned", Some(json!("PROVENANCE_SOURCE_OBSERVED"))),
        ("signed", Some(json!("PROVENANCE_SOURCE_OBSERVED"))),
        ("late", Some(json!("PROVENANCE_SOURCE_OBSERVED"))),
    ] {
        let attempt = ActionAttempt {
            id: id.into(),
            session_id: "sess-trace-origin".into(),
            device_id: endpoint.id.clone(),
            agent_name: "local-agent".into(),
            control_point: if id == "claimed" {
                ControlPoint::Hook
            } else {
                ControlPoint::Sensor
            },
            target: "read-report".into(),
            timestamp: now,
            ..Default::default()
        };
        let mut body = serde_json::to_value(attempt_to_proto(&attempt)).unwrap();
        if let Some(source) = declared {
            body["provenance"] = json!(source);
        } else {
            body.as_object_mut().unwrap().remove("provenance");
        }
        attempts.push(body);
        if matches!(id, "unsigned" | "signed" | "late") {
            let mut receipt =
                grdr_core::policy::evaluate(&attempt, &[], &[], &KillSwitchState::Inactive, now);
            receipt.target = receipt_target_fingerprint(&attempt.target);
            if id != "unsigned" {
                endpoint.key.sign_receipt(&mut receipt).unwrap();
            }
            if id == "late" {
                late_receipt = Some(receipt_to_proto(&receipt));
            } else if id == "unsigned" {
                unsigned_receipt = Some(receipt_to_proto(&receipt));
            } else {
                receipts.push(receipt_to_proto(&receipt));
            }
        }
    }
    let (status, value) = crate::device_auth_tests::post(
        &app,
        ingest(json!({ "deviceId": endpoint.id, "attempts": attempts, "receipts": receipts })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let ingested: IngestBatchResponse = serde_json::from_value(value).unwrap();
    assert_eq!(ingested.accepted, 6);

    let unknown_attempt = {
        let attempt = ActionAttempt {
            id: "unknown".into(),
            session_id: "sess-trace-origin".into(),
            device_id: endpoint.id.clone(),
            agent_name: "local-agent".into(),
            control_point: ControlPoint::Sensor,
            target: "read-report".into(),
            timestamp: now,
            ..Default::default()
        };
        let mut body = serde_json::to_value(attempt_to_proto(&attempt)).unwrap();
        body["provenance"] = json!(99);
        body
    };
    let (status, value) = crate::device_auth_tests::post(
        &app,
        ingest(json!({ "deviceId": endpoint.id, "attempts": [unknown_attempt] })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert!(
        value.to_string().contains("GRDR-PROTO-0007"),
        "expected GRDR-PROTO-0007 rejection for undefined enum tag 99, got: {value}"
    );

    let (status, _) = crate::device_auth_tests::post(
        &app,
        ingest(json!({ "deviceId": endpoint.id, "receipts": [unsigned_receipt.unwrap()] })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let lookup = GetSessionRequest {
        id: "sess-trace-origin".into(),
        ..Default::default()
    };
    let (status, detail): (_, GetSessionResponse) = rpc_post_json(
        &app,
        "/grdr.api.activity.v1alpha1.SessionService/GetSession",
        &lookup,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail.attempts.len(), 5);
    for step in detail.attempts {
        let expected = match step.id.as_str() {
            "signed" => ProvenanceSource::Observed,
            "claimed" => ProvenanceSource::Claimed,
            _ => ProvenanceSource::Unspecified,
        };
        assert_eq!(step.provenance, expected, "{}", step.id);
    }

    let (status, value) = crate::device_auth_tests::post(
        &app,
        ingest(json!({ "deviceId": endpoint.id, "receipts": [late_receipt.unwrap()] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (status, detail): (_, GetSessionResponse) = rpc_post_json(
        &app,
        "/grdr.api.activity.v1alpha1.SessionService/GetSession",
        &lookup,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let late = detail
        .attempts
        .iter()
        .find(|attempt| attempt.id == "late")
        .unwrap();
    assert_eq!(late.provenance, ProvenanceSource::Observed);
}

#[tokio::test]
async fn a_browser_event_reaches_the_event_api_with_control_point_browser() {
    use grdr_model::proto_conv::attempt_to_proto;
    use grdr_model::{ActionAttempt, ControlPoint, ProvenanceSource};
    use grdr_proto::api::verdict::IngestBatchResponse;
    use serde_json::json;

    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let endpoint = crate::device_auth_tests::TestEndpoint::named(&state, "browser-origin");
    endpoint.enrol(&app, &state, "browser-endpoint").await;
    let attempt = ActionAttempt {
        id: "att-browser-1".into(),
        session_id: "sess-browser-chrome-test".into(),
        device_id: endpoint.id.clone(),
        agent_name: "browser-chrome".into(),
        control_point: ControlPoint::Browser,
        target: "chat.example.test".into(),
        provenance: ProvenanceSource::Claimed,
        timestamp: jiff::Timestamp::now(),
        ..Default::default()
    };
    let (status, value) = crate::device_auth_tests::post(
        &app,
        endpoint.request(
            grdr_wire::device_request::INGEST_PATH,
            &json!({
                "deviceId": endpoint.id,
                "attempts": [attempt_to_proto(&attempt)],
                "receipts": [],
            }),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let ingested: IngestBatchResponse = serde_json::from_value(value).unwrap();
    assert_eq!(ingested.accepted, 1);

    let (status, detail): (_, GetSessionResponse) = rpc_post_json(
        &app,
        "/grdr.api.activity.v1alpha1.SessionService/GetSession",
        &GetSessionRequest {
            id: "sess-browser-chrome-test".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let [step] = detail.attempts.as_slice() else {
        panic!(
            "expected one browser attempt, got {}",
            detail.attempts.len()
        );
    };
    assert_eq!(step.id, "att-browser-1");
    assert_eq!(
        step.control_point,
        grdr_proto::common::ControlPoint::Browser
    );
}

#[tokio::test]
async fn aip158_sealed_pagination_and_aip160_filtering() {
    let state = AppState::init(StorageBackend::Memory, true)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);

    // Seed extra devices so we span multiple pages
    for i in 1..=5 {
        let hostname = format!("host-page-{i:02}");
        let device = crate::device_auth_tests::TestEndpoint::named(&state, &hostname);
        let key = crate::device_auth_tests::deployment_key(&state, 1).await;
        let mut report = device.report(&hostname);
        report["os"] = serde_json::json!(if i % 2 == 0 { "linux" } else { "macos" });
        let (status, value) = crate::device_auth_tests::post(
            &app,
            device.request(
                grdr_wire::device_request::ENROL_DEVICE_PATH,
                &report,
                Some(&key.plaintext_token),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
    }

    let (st1, p1): (_, ListDevicesResponse) = rpc_post_json(
        &app,
        "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
        &ListDevicesRequest {
            page_size: 2,
            page_token: String::new(),
            filter: "os = macos".into(),
            order_by: "hostname asc".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(p1.devices.len(), 2);
    let info1 = p1.page_info.into_option().unwrap();
    assert!(info1.has_more);
    assert!(info1.total_size_estimate >= 3);
    assert!(!info1.next_page_token.is_empty());

    let (st2, p2): (_, ListDevicesResponse) = rpc_post_json(
        &app,
        "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
        &ListDevicesRequest {
            page_size: 2,
            page_token: info1.next_page_token.clone(),
            filter: "os = macos".into(),
            order_by: "hostname asc".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert!(!p2.devices.is_empty());
    assert_ne!(p2.devices[0].id, p1.devices[0].id);

    // Filter mismatch with existing page_token -> PAGE_TOKEN_INVALID + ErrorInfo
    let (err_status, headers, err_json) = rpc_post_raw(
        &app,
        "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
        &ListDevicesRequest {
            page_size: 2,
            page_token: info1.next_page_token.clone(),
            filter: "os = linux".into(),
            order_by: "hostname asc".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(err_status, StatusCode::BAD_REQUEST);
    assert!(headers.contains_key("grdr-request-id"));
    assert_eq!(err_json["code"], "invalid_argument");
    assert_eq!(err_json["details"][0]["type"], "google.rpc.ErrorInfo");
    assert_eq!(err_json["details"][0]["debug"]["domain"], "grdr.api");
    assert_eq!(
        err_json["details"][0]["debug"]["reason"],
        "PAGE_TOKEN_INVALID"
    );
    assert_eq!(
        err_json["details"][0]["debug"]["metadata"]["code"],
        "GRDR-API-0011"
    );

    // Tampered token fails
    let (tamper_status, _, tamper_json) = rpc_post_raw(
        &app,
        "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
        &ListDevicesRequest {
            page_size: 2,
            page_token: "tampered_token_xyz".into(),
            filter: String::new(),
            order_by: String::new(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(tamper_status, StatusCode::BAD_REQUEST);
    assert_eq!(
        tamper_json["details"][0]["debug"]["reason"],
        "PAGE_TOKEN_INVALID"
    );

    // Non-filterable / content field rejected with INVALID_FILTER
    let (bad_filter_status, _, bad_filter_json) = rpc_post_raw(
        &app,
        "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
        &ListSessionsRequest {
            page_size: 10,
            page_token: String::new(),
            filter: "target = secret".into(),
            order_by: String::new(),
            lens: None.into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(bad_filter_status, StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_filter_json["details"][0]["debug"]["reason"],
        "INVALID_FILTER"
    );
}

#[tokio::test]
async fn lifecycle_evaluate_approve_replay_and_kill_switch() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = routes::build_router(state.clone(), None);

    let (st, eval_resp): (_, EvaluateResponse) = rpc_post_json(
        &app,
        "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate",
        &EvaluateRequest {
            session_id: Some("sess-int-1".into()),
            device_id: Some("dev-test-1".into()),
            device_name: Some("ci-runner".into()),
            agent_name: "claude-code".into(),
            action_class: action_class_to_proto(grdr_model::ActionClass::FileRead),
            control_point: None,
            target: "/home/ci/.ssh/id_rsa".into(),
            summary: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let receipt = eval_resp.receipt.into_option().unwrap();
    assert_eq!(receipt.verdict, Verdict::StepUp);

    let (st, approvals_resp): (_, ListApprovalsResponse) = rpc_post_json(
        &app,
        "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
        &ListApprovalsRequest {
            filter: "session_id = sess-int-1".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pending = approvals_resp.approvals.into_iter().next().unwrap();
    assert_eq!(pending.status, ApprovalStatus::Pending);

    let approver_key =
        grdr_crypto::SigningKeypair::from_seed(grdr_crypto::sha256_digest(b"tester"));
    let decide_app = routes::build_console_router_with_security(
        state,
        None,
        ServerSecurityConfig {
            principal_tokens: std::collections::BTreeMap::from([(
                "tester-tok".to_owned(),
                crate::auth::PrincipalIdentity {
                    principal_id: "tester".to_owned(),
                    tenant_id: crate::auth::DEFAULT_TENANT.to_owned(),
                    plane: crate::auth::AuthPlane::Console,
                    kind: crate::auth::PrincipalKind::ServiceAccount,
                    roles: crate::access::builtin_roles_without_response(),
                    assurance: crate::auth::ConfirmAssertion::ConfirmedIntent,
                },
            )]),
            step_up_public_keys: std::collections::BTreeMap::from([(
                "tester".to_owned(),
                approver_key.public_key_b64(),
            )]),
            ..Default::default()
        },
    );
    let chal_resp = decide_app
        .clone()
        .oneshot(
            Request::post("/v1/step-up:challenge")
                .header("authorization", "Bearer tester-tok")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(chal_resp.status(), StatusCode::OK);
    let chal_bytes = axum::body::to_bytes(chal_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let chal_json: serde_json::Value = serde_json::from_slice(&chal_bytes).unwrap();
    let challenge = chal_json["challenge"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let decide_path = "/grdr.api.response.v1alpha1.ResponseService/DecideApproval";
    let decide_bytes = serde_json::to_vec(&DecideApprovalRequest {
        id: pending.id,
        approve: true,
        scope: Some(grant_scope_to_proto(GrantScope::Session)),
        note: Some("Verified CI key read".into()),
        actor: Some("tester".into()),
        ..Default::default()
    })
    .unwrap();
    let sig = approver_key.sign_bytes(
        crate::step_up::STEP_UP_DOMAIN,
        &crate::step_up::proof_payload(
            "tester",
            &challenge,
            crate::step_up::ProofScope {
                method: "POST",
                path: decide_path,
                if_match: "",
                body_sha256: &grdr_crypto::sha256_hex(&decide_bytes),
            },
        ),
    );
    let preview_resp = decide_app
        .clone()
        .oneshot(
            Request::post(decide_path)
                .header("authorization", "Bearer tester-tok")
                .header("content-type", "application/json")
                .header("connect-protocol-version", "1")
                .header(crate::confirm::PREVIEW_HEADER, "true")
                .body(Body::from(decide_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(preview_resp.status(), StatusCode::OK);
    let preview_bytes = axum::body::to_bytes(preview_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let preview_json: serde_json::Value = serde_json::from_slice(&preview_bytes).unwrap();
    let nonce = preview_json["nonce"].as_str().unwrap().to_owned();
    let dec_resp = decide_app
        .oneshot(
            Request::post(decide_path)
                .header("authorization", "Bearer tester-tok")
                .header("content-type", "application/json")
                .header("connect-protocol-version", "1")
                .header(crate::confirm::NONCE_HEADER, &nonce)
                .header(crate::step_up::CHALLENGE_HEADER, &challenge)
                .header(crate::step_up::PROOF_HEADER, &sig)
                .body(Body::from(decide_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dec_resp.status(), StatusCode::OK);
    let dec_bytes = axum::body::to_bytes(dec_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let decided: DecideApprovalResponse = serde_json::from_slice(&dec_bytes).unwrap();
    assert_eq!(
        decided.approval.into_option().unwrap().status,
        ApprovalStatus::Approved
    );

    let (st, granted_resp): (_, EvaluateResponse) = rpc_post_json(
        &app,
        "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate",
        &EvaluateRequest {
            session_id: Some("sess-int-1".into()),
            device_id: Some("dev-test-1".into()),
            device_name: Some("ci-runner".into()),
            agent_name: "claude-code".into(),
            action_class: action_class_to_proto(grdr_model::ActionClass::FileRead),
            control_point: None,
            target: "/home/ci/.ssh/id_rsa".into(),
            summary: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let granted = granted_resp.receipt.into_option().unwrap();
    assert_eq!(granted.verdict, Verdict::Allow);
    assert!(granted.grant_id.is_some());

    let (st, replay_resp): (_, ReplayRuleResponse) = rpc_post_json(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/ReplayRule",
        &ReplayRuleRequest {
            id: "essentials.secret-exfil-egress".into(),
            candidate_mode: mode_to_proto(Mode::Block),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(replay_resp.summary.into_option().unwrap().total_scanned >= 1);

    let (st, ks_resp): (_, SetKillSwitchResponse) = rpc_post_json(
        &app,
        "/grdr.api.response.v1alpha1.ResponseService/SetKillSwitch",
        &SetKillSwitchRequest {
            action: KillAction::Freeze.into(),
            scope: KillScope::Organisation.into(),
            target_id: "org-default".into(),
            reason: "Drill".into(),
            duration_minutes: Some(15),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        ks_resp.kill_switch.into_option().unwrap().state,
        KillState::Frozen
    );
}

#[tokio::test]
async fn public_storage_health_does_not_share_console_and_operator_access() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-server-health-realms-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::fleet_key::ensure_online_keys(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let security = ServerSecurityConfig {
        api_token: Some("console-health-test-token".into()),
        operator_token: Some("operator-health-test-token".into()),
        ..Default::default()
    };
    let console = routes::build_console_router_with_security(state.clone(), None, security.clone());
    let operator = routes::build_operator_router_with_security(state, None, security);

    let console_health = console
        .clone()
        .oneshot(
            Request::get("/grdr.api.overview.v1alpha1.OverviewService/GetHealth?encoding=json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(console_health.status(), StatusCode::OK);

    let operator_console_health = operator
        .clone()
        .oneshot(
            Request::get("/grdr.api.overview.v1alpha1.OverviewService/GetHealth?encoding=json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(operator_console_health.status(), StatusCode::NOT_FOUND);

    let operator_health_unauth = operator
        .clone()
        .oneshot(
            Request::get(
                "/grdr.operator.v1alpha1.OperatorService/GetDeploymentHealth?encoding=json",
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(operator_health_unauth.status(), StatusCode::UNAUTHORIZED);

    let operator_health_auth = operator
        .clone()
        .oneshot(
            Request::get(
                "/grdr.operator.v1alpha1.OperatorService/GetDeploymentHealth?encoding=json",
            )
            .header(header::AUTHORIZATION, "Bearer operator-health-test-token")
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(operator_health_auth.status(), StatusCode::OK);

    let inventory = "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices";
    let operator_state = "/grdr.operator.v1alpha1.OperatorService/GetOperatorState";
    let operator_health = "/grdr.operator.v1alpha1.OperatorService/GetDeploymentHealth";
    for (app, uri, token, status) in [
        (
            console.clone(),
            inventory,
            "operator-health-test-token",
            StatusCode::UNAUTHORIZED,
        ),
        (
            console.clone(),
            operator_state,
            "console-health-test-token",
            StatusCode::NOT_FOUND,
        ),
        (
            console,
            operator_health,
            "console-health-test-token",
            StatusCode::NOT_FOUND,
        ),
        (
            operator.clone(),
            operator_state,
            "console-health-test-token",
            StatusCode::UNAUTHORIZED,
        ),
        (
            operator.clone(),
            operator_health,
            "console-health-test-token",
            StatusCode::UNAUTHORIZED,
        ),
        (
            operator,
            inventory,
            "operator-health-test-token",
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = app
            .oneshot(
                Request::post(uri)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn connect_auth_rules_exports_keys_and_privacy_modes() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = routes::build_router_with_security(
        state,
        None,
        ServerSecurityConfig {
            api_token: Some("op-secret".into()),
            operator_token: Some("dedicated-op-secret".into()),
            enroll_token: Some("enroll-secret".into()),
            ..Default::default()
        },
    );

    // Public health succeeds without auth
    let health = app
        .clone()
        .oneshot(
            Request::get("/grdr.api.overview.v1alpha1.OverviewService/GetHealth")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // Operator RPC without token -> Connect 401 Unauthenticated
    let unauth = app
        .clone()
        .oneshot(
            Request::post("/grdr.api.overview.v1alpha1.OverviewService/GetOverview")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    let unauth_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(unauth.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(unauth_json["code"], "unauthenticated");

    // With operator bearer token -> ListKeys, ExportOcsf, ExportAuditJsonl work
    let keys_resp = app
        .clone()
        .oneshot(
            Request::post("/grdr.api.overview.v1alpha1.OverviewService/ListKeys")
                .header(header::AUTHORIZATION, "Bearer op-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(keys_resp.status(), StatusCode::OK);
    let keys: ListKeysResponse = serde_json::from_slice(
        &axum::body::to_bytes(keys_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!keys.keys.is_empty());

    let ocsf_resp = app
        .clone()
        .oneshot(
            Request::post("/grdr.api.overview.v1alpha1.OverviewService/ExportOcsf")
                .header(header::AUTHORIZATION, "Bearer op-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    let ocsf: ExportOcsfResponse = serde_json::from_slice(
        &axum::body::to_bytes(ocsf_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(ocsf.payload.contains("activity_id"));

    let audit_resp = app
        .oneshot(
            Request::post("/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl")
                .header(header::AUTHORIZATION, "Bearer op-secret")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    let audit: ExportAuditJsonlResponse = serde_json::from_slice(
        &axum::body::to_bytes(audit_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(!audit.payload.is_empty());
}

#[tokio::test]
async fn connect_inventory_query_browser_policy_and_sqlite_persistence() {
    let mut state = AppState::init(StorageBackend::Memory, true)
        .unwrap()
        .with_placed_fleet_key();
    state.device_endpoint.origin = Some("https://grdr.example.test".into());
    let app = routes::build_router(state, None);

    // Connect config + deployment key + MDM + readiness
    let (st, cfg): (_, GetConnectConfigResponse) = rpc_post_json(
        &app,
        "/grdr.api.inventory.v1alpha1.InventoryService/GetConnectConfig",
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        cfg.installers.is_empty(),
        "no release manifest is configured"
    );

    let (st, created): (_, CreateDeploymentKeyResponse) = rpc_post_json(
        &app,
        "/grdr.api.inventory.v1alpha1.InventoryService/CreateDeploymentKey",
        &CreateDeploymentKeyRequest {
            label: "Finance Pilot".into(),
            wave: "wave-3".into(),
            install_profile: grdr_proto::common::InstallProfile::Protected.into(),
            max_uses: 25,
            ttl_days: 30,
            requires_approval: false,
            readers: Vec::new(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let key = created.key.clone().into_option().unwrap();
    let (st, mdm): (_, RenderMdmConfigResponse) = rpc_post_json(
        &app,
        "/grdr.api.inventory.v1alpha1.InventoryService/RenderMdmConfig",
        &RenderMdmConfigRequest {
            format: mdm_format_to_proto(MdmFormat::JamfMobileconfig),
            deployment_key_id: Some(key.id.clone()),
            include_browser_extension: true,
            update_authority: "managed".into(),
            enrolment_key: String::new(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        mdm.payload
            .contains("'install' 'apply' '--install-file' 'install.toml'")
    );
    assert!(
        mdm.payload
            .contains("server_origin = \"https://grdr.example.test\"")
    );
    assert!(!mdm.payload.contains(&key.token_preview));
    let (st, _): (_, serde_json::Value) = rpc_post_json(
        &app,
        "/grdr.api.inventory.v1alpha1.InventoryService/RenderMdmConfig",
        &RenderMdmConfigRequest {
            format: mdm_format_to_proto(MdmFormat::IntuneWin32),
            deployment_key_id: Some(key.id.clone()),
            include_browser_extension: false,
            update_authority: "managed".into(),
            enrolment_key: "grdr_wk_not_this_key".into(),
            ..Default::default()
        },
    )
    .await;
    assert_ne!(
        st,
        StatusCode::OK,
        "an enrolment key must belong to the selected key"
    );

    let (st, revoked): (_, RevokeDeploymentKeyResponse) = rpc_post_json(
        &app,
        "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDeploymentKey",
        &RevokeDeploymentKeyRequest {
            id: key.id,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        revoked.key.into_option().unwrap().status,
        DeploymentKeyStatus::Revoked
    );

    let (st, ready): (_, CheckIntegrationReadinessResponse) = rpc_post_json(
        &app,
        "/grdr.api.inventory.v1alpha1.InventoryService/CheckIntegrationReadiness",
        &CheckIntegrationReadinessRequest {
            id: cfg.integrations[0].id.clone(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !ready
            .integration
            .into_option()
            .unwrap()
            .readiness_checks
            .is_empty()
    );

    // Progressive query + users + privacy
    let (st, schema): (_, GetQuerySchemaResponse) = rpc_post_json(
        &app,
        "/grdr.api.activity.v1alpha1.SessionService/GetQuerySchema",
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(schema.entities.iter().any(|e| e.name == "users"));

    let (st, _): (_, GetQueryEntitiesResponse) = rpc_post_json(
        &app,
        "/grdr.api.activity.v1alpha1.SessionService/GetQueryEntities",
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _): (_, GetQueryUserIntentResponse) = rpc_post_json(
        &app,
        "/grdr.api.activity.v1alpha1.SessionService/GetQueryUserIntent",
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, sample): (_, SampleQueryResponse) = rpc_post_json(
        &app,
        "/grdr.api.activity.v1alpha1.SessionService/SampleQuery",
        &SampleQueryRequest {
            entity: "attempts".into(),
            columns: vec!["id".into(), "agent_name".into()],
            limit: Some(50),
            filter_text: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        sample.plan.into_option().unwrap().effective_limit,
        grdr_model::MAX_SAMPLE_LIMIT
    );

    // Rule create/update/delete + privacy toggle
    let (st, created_rule): (_, CreateRuleResponse) = rpc_post_json(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/CreateRule",
        &CreateRuleRequest {
            pack_id: None,
            title: "Custom Net Guard".into(),
            description: "Block suspicious curl".into(),
            mode: mode_to_proto(Mode::Watch),
            min_grade: None,
            matcher: Some(RuleMatch {
                action_classes: vec![ActionClass::NetRequest.into()],
                target_prefixes: vec!["http://".into()],
                target_contains: vec![],
                agents: vec![],
                ..Default::default()
            })
            .into(),
            reason_template: "Blocked plaintext HTTP".into(),
            cedar: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rule_id = created_rule.rule.into_option().unwrap().id;
    let (st, _): (_, UpdateRuleModeResponse) = rpc_post_json(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/UpdateRuleMode",
        &UpdateRuleModeRequest {
            id: rule_id.clone(),
            mode: mode_to_proto(Mode::Ask),
            replay_confirmed: Some(true),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _): (_, serde_json::Value) = rpc_post_json(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/UpdateRule",
        &UpdateRuleRequest {
            id: rule_id.clone(),
            title: Some("Custom Net Guard v2".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _): (_, serde_json::Value) = rpc_post_json(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/DeleteRule",
        &DeleteRuleRequest {
            id: rule_id,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    let (st, packs): (_, ListPacksResponse) = rpc_post_json(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/ListPacks",
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!packs.packs.is_empty());

    let (st, users): (_, ListUsersResponse) = rpc_post_json(
        &app,
        "/grdr.api.tenancy.v1alpha1.UserService/ListUsers",
        &ListUsersRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let first_uid = users.users[0].id.clone();
    let (st, udetail): (_, GetUserResponse) = rpc_post_json(
        &app,
        "/grdr.api.tenancy.v1alpha1.UserService/GetUser",
        &GetUserRequest {
            id: first_uid,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(udetail.user.is_set());

    let (st, _): (_, serde_json::Value) = rpc_post_json(
        &app,
        "/grdr.api.tenancy.v1alpha1.UserService/UpdatePrivacyConfig",
        &UpdatePrivacyConfigRequest {
            identity_mode: Some(identity_mode_to_proto(IdentityMode::Pseudonymous)),
            user_risk_scoring: Some(false),
            actor: Some("admin".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Browser policies + evaluate
    let (st, bp_list): (_, ListBrowserPoliciesResponse) = rpc_post_json(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/ListBrowserPolicies",
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bp_list.policies.len(), 5);
    let (st, bp_upd): (_, UpdateBrowserPolicyResponse) = rpc_post_json(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/UpdateBrowserPolicy",
        &UpdateBrowserPolicyRequest {
            id: "gemini".into(),
            mode: Some(mode_to_proto(Mode::Ask)),
            block_file_uploads: Some(true),
            block_secret_paste: None,
            managed_extension_only: Some(true),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        bp_upd.policy.into_option().unwrap().mode,
        mode_to_proto(Mode::Ask)
    );
    let (st, bp_eval): (_, EvaluateBrowserResponse) = rpc_post_json(
        &app,
        "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateBrowser",
        &EvaluateBrowserRequest {
            app_id: "chatgpt".into(),
            domain: "chatgpt.com".into(),
            dlp_class: browser_dlp_to_proto(BrowserDlpClass::FileUpload),
            file_extension: Some(".env".into()),
            has_secret_match: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bp_eval.verdict, Verdict::Deny);

    let (st, inc_list): (_, ListIncidentsResponse) = rpc_post_json(
        &app,
        "/grdr.api.response.v1alpha1.ResponseService/ListIncidents",
        &ListIncidentsRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!inc_list.incidents.is_empty());

    let (st, sess_det): (_, GetSessionResponse) = rpc_post_json(
        &app,
        "/grdr.api.activity.v1alpha1.SessionService/GetSession",
        &GetSessionRequest {
            id: "sess-demo-refactor".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(sess_det.session.is_set());

    // Embedded storage reopen check
    let dir = std::env::temp_dir().join(format!(
        "grdr-server-connect-sqlite-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    {
        crate::fleet_key::ensure_online_keys(&dir);
        let disk_state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
        let disk_app = routes::build_router(disk_state.clone(), None);
        crate::device_auth_tests::TestEndpoint::named(&disk_state, "sqlite-runner")
            .enrol(&disk_app, &disk_state, "sqlite-runner")
            .await;
    }
    let reopened = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    assert_eq!(
        reopened
            .overview(crate::auth::DEFAULT_TENANT)
            .await
            .expect("overview")
            .total_devices,
        1
    );
    let health_resp = routes::build_router(reopened.clone(), None)
        .oneshot(
            Request::get("/grdr.api.overview.v1alpha1.OverviewService/GetHealth?encoding=json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let health_bytes = axum::body::to_bytes(health_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let health: serde_json::Value = serde_json::from_slice(&health_bytes).unwrap();
    assert_eq!(health["storageMode"]["kind"], "STORAGE_KIND_SQLITE");
    assert_eq!(
        health["storageMode"]["schemaVersion"],
        grdr_ports::RELATIONAL_SCHEMA_STEPS.last().unwrap().version
    );
    assert_eq!(
        StorageBackend::Ha {
            postgres_dsn: "postgres://grdr@db:5432/grdr".to_owned().into(),
            operator_postgres_dsn: "postgres://grdr_operator@db:5432/grdr".to_owned().into(),
            lake: grdr_server_config::ClusterLake::Dir(dir.join("objects")),
            state_dir: dir.join("state"),
        }
        .storage_mode(7),
        grdr_model::StorageMode::Postgres { schema_version: 7 }
    );
    assert!(
        AppState::init_with_profile(ProfileKind::Ha, StorageBackend::Disk(dir.clone()), false)
            .is_err()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn profile_validation_and_embedded_lake_pipeline_work() {
    use crate::store::{
        BlobAdapterKind, BusAdapterKind, CODE_STORE_PROFILE_MISMATCH, LakeAdapterKind,
        ProfileAdapterSet, RelationalAdapterKind, validate_profile_adapters,
    };
    use grdr_ports::{LakeAggOp, LakeAggSpec, LakeQueryIr, RetentionClass};

    assert!(
        validate_profile_adapters(
            ProfileKind::Embedded,
            &ProfileAdapterSet::expected_for_profile(ProfileKind::Embedded),
        )
        .is_ok()
    );
    let bad_ha = ProfileAdapterSet {
        relational: RelationalAdapterKind::Sqlite,
        bus: BusAdapterKind::Log,
        blobs: BlobAdapterKind::ObjectStore,
        lake: LakeAdapterKind::ObjectStorage,
    };
    let err = validate_profile_adapters(ProfileKind::Ha, &bad_ha).unwrap_err();
    assert_eq!(err.code, CODE_STORE_PROFILE_MISMATCH);

    let bad_dist = ProfileAdapterSet {
        relational: RelationalAdapterKind::Postgres,
        bus: BusAdapterKind::Log,
        blobs: BlobAdapterKind::ObjectStore,
        lake: LakeAdapterKind::ObjectStorage,
    };
    let err = validate_profile_adapters(ProfileKind::Distributed, &bad_dist).unwrap_err();
    assert_eq!(err.code, CODE_STORE_PROFILE_MISMATCH);

    let dir = std::env::temp_dir().join(format!(
        "grdr-server-lake-e2e-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    crate::fleet_key::ensure_online_keys(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let app = routes::build_router(state.clone(), None);

    let (st, _): (_, EvaluateResponse) = rpc_post_json(
        &app,
        "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate",
        &EvaluateRequest {
            session_id: Some("sess-lake-e2e".into()),
            device_id: Some("dev-lake-1".into()),
            device_name: Some("lake-host".into()),
            agent_name: "claude-code".into(),
            action_class: ActionClass::FileRead.into(),
            target: "~/.ssh/id_rsa".into(),
            summary: Some("Read ssh key".into()),
            control_point: Some(grdr_proto::common::ControlPoint::Hook.into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let future_ms = jiff::Timestamp::now()
        .as_millisecond()
        .saturating_add(60_000);
    let flushed = state.flush_lake(future_ms).unwrap();
    assert!(flushed.rows_flushed >= 1);
    assert!(state.lake_manifest().unwrap().is_some());

    let timeline = state
        .query_lake(&LakeQueryIr::Timeline {
            root_session_id: "sess-lake-e2e".into(),
            time_window: None,
            include_content: false,
            limit: 10,
        })
        .unwrap();
    assert_eq!(timeline.rows.len(), 1);

    let agg = state
        .query_lake(&LakeQueryIr::Aggregate {
            retention_class: RetentionClass::Decision,
            time_window: None,
            group_by: vec!["device_id".into()],
            aggregations: vec![LakeAggSpec {
                alias: "total".into(),
                op: LakeAggOp::Count,
                field: None,
            }],
            predicates: vec![],
        })
        .unwrap();
    assert_eq!(agg.rows.len(), 1);

    let compacted = state.compact_lake(future_ms).unwrap();
    assert!(compacted.segments_compacted >= 1);

    let receipt = state
        .erase_lake_session("sess-lake-e2e", "retention_drill", future_ms)
        .unwrap();
    assert_eq!(receipt.archive_segments_reduced, 1);

    // Ensure raw unencrypted ingest/events/offset-*.json copies are never written.
    assert!(
        !dir.join("blobs")
            .join("org=org-embedded")
            .join("ingest")
            .exists()
    );

    // Profile mismatch flag validation (P6/D-33)
    assert_eq!(
        StorageBackend::from_profile_flags(
            ProfileKind::Embedded,
            false,
            None,
            Some("postgres://grdr@localhost:5432/grdr".to_owned().into()),
            None,
            None,
            None,
        )
        .unwrap_err()
        .code,
        CODE_STORE_PROFILE_MISMATCH
    );
    assert_eq!(
        StorageBackend::from_profile_flags(
            ProfileKind::Ha,
            true,
            None,
            Some("postgres://grdr@localhost:5432/grdr".to_owned().into()),
            Some(
                "postgres://grdr_operator@localhost:5432/grdr"
                    .to_owned()
                    .into()
            ),
            None,
            Some(grdr_server_config::ClusterLake::Dir(dir.join("bucket"))),
        )
        .unwrap_err()
        .code,
        CODE_STORE_PROFILE_MISMATCH
    );
    assert_eq!(
        StorageBackend::from_profile_flags(
            ProfileKind::Ha,
            false,
            Some(dir.join("bucket")),
            Some("postgres://grdr@localhost:5432/grdr".to_owned().into()),
            Some(
                "postgres://grdr_operator@localhost:5432/grdr"
                    .to_owned()
                    .into()
            ),
            None,
            Some(grdr_server_config::ClusterLake::Dir(dir.join("bucket"))),
        )
        .unwrap_err()
        .code,
        CODE_STORE_PROFILE_MISMATCH
    );
    assert_eq!(
        StorageBackend::from_profile_flags(
            ProfileKind::Ha,
            false,
            Some(dir.join("other").join("..").join("bucket")),
            Some("postgres://grdr@localhost:5432/grdr".to_owned().into()),
            Some(
                "postgres://grdr_operator@localhost:5432/grdr"
                    .to_owned()
                    .into()
            ),
            None,
            Some(grdr_server_config::ClusterLake::Dir(dir.join("bucket"))),
        )
        .unwrap_err()
        .code,
        CODE_STORE_PROFILE_MISMATCH
    );
    let existing_bucket = dir.join("existing-bucket");
    std::fs::create_dir_all(&existing_bucket).unwrap();
    assert_eq!(
        StorageBackend::from_profile_flags(
            ProfileKind::Ha,
            false,
            Some(existing_bucket.join("nested-nonexistent-state")),
            Some("postgres://grdr@localhost:5432/grdr".to_owned().into()),
            Some(
                "postgres://grdr_operator@localhost:5432/grdr"
                    .to_owned()
                    .into()
            ),
            None,
            Some(grdr_server_config::ClusterLake::Dir(existing_bucket)),
        )
        .unwrap_err()
        .code,
        CODE_STORE_PROFILE_MISMATCH
    );
    let no_operator = StorageBackend::from_profile_flags(
        ProfileKind::Ha,
        false,
        None,
        Some("postgres://grdr@localhost:5432/grdr".to_owned().into()),
        None,
        None,
        Some(grdr_server_config::ClusterLake::Dir(dir.join("ha-bucket"))),
    )
    .unwrap_err();
    assert_eq!(no_operator.code, CODE_STORE_PROFILE_MISMATCH);
    assert!(no_operator.message.contains("--operator-postgres-dsn"));
    let shared_role = StorageBackend::Ha {
        postgres_dsn: "postgres://grdr@localhost:5432/grdr".to_owned().into(),
        operator_postgres_dsn: "postgres://grdr@localhost:5432/grdr".to_owned().into(),
        lake: grdr_server_config::ClusterLake::Dir(dir.join("shared-role-bucket")),
        state_dir: dir.join("shared-role-state"),
    };
    assert_eq!(
        validate_backend_endpoints(ProfileKind::Ha, &shared_role, BackendTrust::default())
            .unwrap_err()
            .code,
        grdr_rel_postgres::CODE_PG_CONFIG,
        "the operator realm must log in as a role of its own"
    );
    let ha_backend = StorageBackend::from_profile_flags(
        ProfileKind::Ha,
        false,
        None,
        Some("postgres://grdr@localhost:5432/grdr".to_owned().into()),
        Some(
            "postgres://grdr_operator@localhost:5432/grdr"
                .to_owned()
                .into(),
        ),
        None,
        Some(grdr_server_config::ClusterLake::Dir(dir.join("ha-bucket"))),
    )
    .unwrap();
    match &ha_backend {
        StorageBackend::Ha {
            lake: grdr_server_config::ClusterLake::Dir(object_store_dir),
            state_dir,
            ..
        } => {
            assert!(!state_dir.starts_with(object_store_dir));
        }
        other => panic!("expected Ha backend, got {other:?}"),
    }

    assert_eq!(
        StorageBackend::Memory
            .migrate_postgres_with_dsn(
                "postgres://owner@localhost:5432/grdr?sslmode=verify-full",
                None,
            )
            .unwrap_err()
            .code,
        grdr_rel_postgres::CODE_PG_CONFIG
    );
    assert_eq!(
        ha_backend
            .migrate_postgres_with_dsn("   ", None)
            .unwrap_err()
            .code,
        grdr_rel_postgres::CODE_PG_CONFIG
    );
    assert_eq!(
        ha_backend
            .migrate_postgres_from_reader(std::io::Cursor::new(b"   "), None)
            .unwrap_err()
            .code,
        grdr_rel_postgres::CODE_PG_CONFIG
    );
    let oversized_stdin = vec![b'a'; 70_000];
    assert_eq!(
        ha_backend
            .migrate_postgres_from_reader(std::io::Cursor::new(oversized_stdin), None)
            .unwrap_err()
            .code,
        grdr_rel_postgres::CODE_PG_CONFIG
    );
    assert_eq!(
        ha_backend
            .migrate_postgres_with_dsn("postgres://owner@localhost:5432/grdr?sslmode=require", None)
            .unwrap_err()
            .code,
        grdr_ports::transport::CODE_BACKEND_TLS
    );

    let secret_ha = StorageBackend::Ha {
        postgres_dsn: "postgres://grdr:topsecret_pg_pw@db.internal:5432/grdr?password=qpsecret"
            .to_owned()
            .into(),
        operator_postgres_dsn: "postgres://grdr_operator:op_secret_pw@db.internal:5432/grdr"
            .to_owned()
            .into(),
        lake: grdr_server_config::ClusterLake::Dir(dir.join("s-bucket")),
        state_dir: dir.join("s-state"),
    };
    let secret_ha_dbg = format!("{secret_ha:?}");
    assert!(!secret_ha_dbg.contains("topsecret_pg_pw"));
    assert!(!secret_ha_dbg.contains("qpsecret"));
    assert!(!secret_ha_dbg.contains("op_secret_pw"));
    assert!(secret_ha_dbg.contains("[REDACTED]"));

    let secret_dist = StorageBackend::Distributed {
        postgres_dsn: "postgres://grdr:topsecret_pg_pw@db.internal:5432/grdr"
            .to_owned()
            .into(),
        operator_postgres_dsn: "postgres://grdr_operator:op_secret_pw@db.internal:5432/grdr"
            .to_owned()
            .into(),
        nats_url: "nats://natsuser:natspass_secret@nats.internal:4222?token=toksecret".into(),
        lake: grdr_server_config::ClusterLake::Dir(dir.join("d-bucket")),
        state_dir: dir.join("d-state"),
    };
    let secret_dist_dbg = format!("{secret_dist:?}");
    assert!(!secret_dist_dbg.contains("topsecret_pg_pw"));
    assert!(!secret_dist_dbg.contains("op_secret_pw"));
    assert!(!secret_dist_dbg.contains("natspass_secret"));
    assert!(!secret_dist_dbg.contains("toksecret"));
    assert!(secret_dist_dbg.contains("[REDACTED]"));

    let contract_dir = dir.join("too-new-schema");
    std::fs::create_dir_all(&contract_dir).unwrap();
    let db_path = contract_dir.join("relational.sqlite3");
    const NEXT_EXPAND: grdr_ports::MigrationStep = grdr_ports::MigrationStep {
        version: 10,
        name: "0010_expand_future",
        phase: grdr_ports::MigrationPhase::Expand,
        release: "0.2.0",
        requires: 0,
    };
    const NEXT_CONTRACT: grdr_ports::MigrationStep = grdr_ports::MigrationStep {
        version: 11,
        name: "0011_contract_future",
        phase: grdr_ports::MigrationPhase::Contract,
        release: "0.3.0",
        requires: 10,
    };
    let mut future = grdr_rel_sqlite::SQLITE_MIGRATIONS.to_vec();
    future.push(grdr_ports::DialectMigration {
        step: &NEXT_EXPAND,
        sql: "ALTER TABLE device ADD COLUMN future_tag TEXT;",
    });
    future.push(grdr_ports::DialectMigration {
        step: &NEXT_CONTRACT,
        sql: "ALTER TABLE device DROP COLUMN hostname;",
    });
    grdr_rel_sqlite::SqliteRelationalStore::open_with(
        &db_path,
        &future,
        grdr_ports::SchemaApply::Contract,
    )
    .unwrap();
    let Err(refused) = AppState::init(StorageBackend::Disk(contract_dir), false) else {
        panic!("expected future contract schema refusal");
    };
    assert_eq!(refused.code, grdr_ports::CODE_MIGRATION_SCHEMA_TOO_NEW);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn liveness_and_readiness_routes_decouple_db_schema_failure() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    *state.schema_health.write().await = Err(grdr_model::CodedError::new(
        grdr_model::error::CODE_STORE_IO,
        "simulated db outage",
        "Check database connectivity.",
    ));
    let app = routes::build_router(state, None);

    let liveness = app
        .clone()
        .oneshot(Request::get("/v1/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(liveness.status(), StatusCode::OK);

    let readiness = app
        .oneshot(
            Request::get("/grdr.api.overview.v1alpha1.OverviewService/GetHealth?encoding=json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(readiness.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn connect_rejects_over_limit_repeated_lists() {
    let caps = grdr_schema::limits::load_embedded_limits()
        .unwrap()
        .model
        .max_repeated_items;
    let to_len = |v: u64| usize::try_from(v).unwrap();

    let state = AppState::init(StorageBackend::Memory, true)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let endpoint = crate::device_auth_tests::TestEndpoint::named(&state, "cap-host");
    endpoint.enrol(&app, &state, "cap-host").await;

    let checkin_body = serde_json::to_value(DeviceCheckinRequest {
        device_id: Some(endpoint.id.clone()),
        hostname: "cap-host".into(),
        agents: vec![DiscoveredAgent::default(); to_len(caps.device_agents) + 1],
        ..Default::default()
    })
    .unwrap();
    let (status, body) = crate::device_auth_tests::post(
        &app,
        endpoint.request(grdr_wire::device_request::CHECKIN_PATH, &checkin_body, None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.to_string()
            .contains(grdr_model::error::CODE_INVALID_INPUT),
        "expected coded model error in {body}"
    );

    assert_bad_request_model_code(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/CreateRule",
        &CreateRuleRequest {
            pack_id: None,
            title: "Over-limit rule".into(),
            description: "Reject huge matcher".into(),
            mode: mode_to_proto(Mode::Watch),
            min_grade: None,
            matcher: Some(RuleMatch {
                target_prefixes: vec!["/p".into(); to_len(caps.rule_match_items) + 1],
                ..Default::default()
            })
            .into(),
            reason_template: "Blocked".into(),
            cedar: None,
            ..Default::default()
        },
    )
    .await;

    let ingest_body = serde_json::to_value(IngestBatchRequest {
        device_id: endpoint.id.clone(),
        attempts: vec![ActionAttempt {
            secondary_actions: vec![
                SecondaryAction::default();
                to_len(caps.attempt_secondary_actions) + 1
            ],
            ..Default::default()
        }],
        receipts: Vec::new(),
        ..Default::default()
    })
    .unwrap();
    let (status, body) = crate::device_auth_tests::post(
        &app,
        endpoint.request(grdr_wire::device_request::INGEST_PATH, &ingest_body, None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.to_string()
            .contains(grdr_model::error::CODE_INVALID_INPUT),
        "expected coded model error in {body}"
    );
}

#[tokio::test]
async fn connect_json_rejects_unknown_fields_with_invalid_argument_and_accepts_snake_case() {
    use grdr_proto::api::policy::CreateRuleRequest;
    use grdr_proto::proto3_json::ProtoJsonOptions;

    use crate::connect_codec::decode_payload_with_options;
    use crate::connect_error::WireEncoding;

    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let max_depth = state.limits.server.rest.json_max_depth;
    let max_body_bytes = state.limits.server.rest.max_body_bytes;
    let app = routes::build_router(state, None);

    let bad_raw = r#"{"id":"sess-1","bogusUnknownKey":123}"#;
    let resp = app
        .clone()
        .oneshot(
            Request::post("/grdr.api.activity.v1alpha1.SessionService/GetSession")
                .header(header::AUTHORIZATION, "Bearer test-console-token")
                .header(header::CONTENT_TYPE, "application/json")
                .header("connect-protocol-version", "1")
                .body(Body::from(bad_raw))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let err_json: serde_json::Value = serde_json::from_slice(&err_bytes).unwrap();
    assert_eq!(err_json["code"], "invalid_argument");
    assert_eq!(
        err_json["details"][0]["debug"]["reason"],
        "INVALID_JSON_PAYLOAD"
    );

    let over_depth = format!(
        "{{\"lens\":{}\"filter\":\"x\"{} }}",
        "{".repeat(max_depth),
        "}".repeat(max_depth)
    );
    for (path, payload, label) in [
        (
            "/grdr.api.activity.v1alpha1.SessionService/GetSession",
            String::new(),
            "empty POST body",
        ),
        (
            "/grdr.api.activity.v1alpha1.SessionService/GetSession",
            r#"{"id":"a","id":"b"}"#.to_owned(),
            "duplicate JSON keys",
        ),
        (
            "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
            over_depth,
            "excess JSON nesting depth",
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::post(path)
                    .header(header::AUTHORIZATION, "Bearer test-console-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("connect-protocol-version", "1")
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{label}");
        let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let err: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(
            err["details"][0]["debug"]["reason"], "INVALID_JSON_PAYLOAD",
            "{label}"
        );
    }
    assert!(
        err_json["message"]
            .as_str()
            .unwrap_or_default()
            .contains("bogusUnknownKey"),
        "{err_json}"
    );
    assert!(
        decode_payload_with_options::<GetSessionRequest>(
            WireEncoding::Json,
            bad_raw.as_bytes(),
            ProtoJsonOptions::client_tolerant(),
            max_body_bytes,
        )
        .is_ok()
    );

    let legacy_enum = br#"{"title":"t","description":"d","mode":"block","reasonTemplate":"r"}"#;
    let strict_err = decode_payload_with_options::<CreateRuleRequest>(
        WireEncoding::Json,
        legacy_enum,
        ProtoJsonOptions::strict(),
        max_body_bytes,
    )
    .expect_err("strict mode must reject lowercase (wire_name) enum");
    let strict_err_json = serde_json::to_value(format!("{strict_err:?}")).unwrap_or_default();
    assert!(
        strict_err_json
            .as_str()
            .unwrap_or_default()
            .contains("INVALID_JSON_PAYLOAD"),
        "{strict_err_json}"
    );
    assert!(
        decode_payload_with_options::<CreateRuleRequest>(
            WireEncoding::Json,
            legacy_enum,
            ProtoJsonOptions::server_pre_941_compat(),
            max_body_bytes,
        )
        .is_ok()
    );

    let camel_req = br#"{"pageSize":2,"orderBy":"hostname asc"}"#;
    let snake_req = br#"{"page_size":2,"order_by":"hostname asc"}"#;
    let decoded_camel =
        decode_payload_with_options::<grdr_proto::api::inventory::ListDevicesRequest>(
            WireEncoding::Json,
            camel_req,
            ProtoJsonOptions::server_pre_941_compat(),
            max_body_bytes,
        )
        .unwrap();
    let decoded_snake =
        decode_payload_with_options::<grdr_proto::api::inventory::ListDevicesRequest>(
            WireEncoding::Json,
            snake_req,
            ProtoJsonOptions::server_pre_941_compat(),
            max_body_bytes,
        )
        .unwrap();
    assert_eq!(decoded_camel, decoded_snake);

    let post_raw = |payload: &'static [u8]| {
        let router = app.clone();
        async move {
            let r = router
                .oneshot(
                    Request::post("/grdr.api.inventory.v1alpha1.InventoryService/ListDevices")
                        .header(header::AUTHORIZATION, "Bearer test-console-token")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header("connect-protocol-version", "1")
                        .body(Body::from(payload))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = r.status();
            let bytes = axum::body::to_bytes(r.into_body(), usize::MAX)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            (status, body)
        }
    };
    let (st_camel, camel_body) = post_raw(camel_req).await;
    let (st_snake, snake_body) = post_raw(snake_req).await;
    assert_eq!(st_camel, StatusCode::OK);
    assert_eq!(st_snake, StatusCode::OK);
    assert_eq!(
        camel_body["pageInfo"]["totalSizeEstimate"],
        snake_body["pageInfo"]["totalSizeEstimate"]
    );
    assert_eq!(
        camel_body["pageInfo"]["hasMore"],
        snake_body["pageInfo"]["hasMore"]
    );
    assert!(
        camel_body["pageInfo"]["nextPageToken"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        snake_body["pageInfo"]["nextPageToken"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert_eq!(camel_body["revision"], snake_body["revision"]);
    fn device_ids(body: &serde_json::Value) -> Vec<&str> {
        body["devices"]
            .as_array()
            .expect("devices array")
            .iter()
            .map(|d| d["id"].as_str().expect("device id"))
            .collect()
    }
    let camel_ids = device_ids(&camel_body);
    assert_eq!(camel_ids.len(), 2);
    assert_eq!(camel_ids, device_ids(&snake_body));
}

async fn assert_bad_request_model_code<Req: Serialize>(app: &Router, path: &str, req: &Req) {
    let (status, _, body) = rpc_post_raw(app, path, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body.to_string()
            .contains(grdr_model::error::CODE_INVALID_INPUT),
        "expected coded model error in {body}"
    );
}

#[tokio::test]
async fn org_intel_rpc_lifecycle_role_ceiling_watermark_and_checkin() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router(state.clone(), None);
    let endpoint = crate::device_auth_tests::TestEndpoint::named(&state, "dev-org-intel");
    endpoint.enrol(&app, &state, "intel-host").await;

    let sample = include_str!("../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json");
    let exp = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(3600))
        .unwrap()
        .to_string();

    // 1. Draft UpsertOrgIntelPack enforces Deployment ceiling (Ask ok, Block rejected) & P7 mode check.
    let (st, _, _) = rpc_post_raw(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/UpsertOrgIntelPack",
        &UpsertOrgIntelPackRequest {
            signed_pack: None.into(),
            id: "org.dep".into(),
            version: 1,
            expires_at: exp.clone(),
            mode: mode_to_proto(Mode::Block),
            pack: sample.into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let p7_sample = sample.replacen("{", r#"{"mode":"block","#, 1);
    let (st, _, _) = rpc_post_raw(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/UpsertOrgIntelPack",
        &UpsertOrgIntelPackRequest {
            signed_pack: None.into(),
            id: "org.dep".into(),
            version: 1,
            expires_at: exp.clone(),
            mode: mode_to_proto(Mode::Ask),
            pack: p7_sample,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, up_dep): (_, UpsertOrgIntelPackResponse) = rpc_post_json(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/UpsertOrgIntelPack",
        &UpsertOrgIntelPackRequest {
            signed_pack: None.into(),
            id: "org.dep".into(),
            version: 1,
            expires_at: exp.clone(),
            mode: mode_to_proto(Mode::Ask),
            pack: sample.into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(up_dep.pack.is_set());

    // 2. RegisterOrgIntelKey rejects unrelated purposes and registers OrgIntelOrganisation key.
    let org_key = grdr_crypto::SigningKeypair::generate().unwrap();
    let (st, _, _) = rpc_post_raw(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/RegisterOrgIntelKey",
        &RegisterOrgIntelKeyRequest {
            key: Some(key_to_proto(&org_key.public_info_for(&[KeyPurpose::Grant]))).into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // The deployment role is the server's own key: a tenant cannot register one.
    let (st, _, _) = rpc_post_raw(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/RegisterOrgIntelKey",
        &RegisterOrgIntelKeyRequest {
            key: Some(key_to_proto(
                &org_key.public_info_for(&[KeyPurpose::OrgIntel]),
            ))
            .into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, reg_resp): (_, RegisterOrgIntelKeyResponse) = rpc_post_json(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/RegisterOrgIntelKey",
        &RegisterOrgIntelKeyRequest {
            key: Some(key_to_proto(
                &org_key.public_info_for(&[KeyPurpose::OrgIntelOrganisation]),
            ))
            .into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(reg_resp.key.is_set());

    // 3. Organisation-signed Block pack upserts cleanly, and check-in delivers both active packs.
    let signed_block = grdr_intel::sign_org_intel_pack(
        &org_key,
        grdr_intel::OrgIntelPackDraft {
            id: "org.block",
            version: 2,
            expires_at: exp.parse().unwrap(),
            mode: Mode::Block,
            signer_role: grdr_intel::OrgIntelSignerRole::Organisation,
            pack: sample,
        },
    )
    .unwrap();
    let (st, _): (_, UpsertOrgIntelPackResponse) = rpc_post_json(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/UpsertOrgIntelPack",
        &UpsertOrgIntelPackRequest {
            signed_pack: Some(signed_org_intel_pack_to_proto(&signed_block)).into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, listed): (_, ListOrgIntelPacksResponse) = rpc_post_json(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/ListOrgIntelPacks",
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(listed.packs.len(), 2);

    // 4. Device check-in response carries the active signed org-intel packs.
    let checkin_body = serde_json::json!({ "hostname": "intel-host" });
    let (st, reply_val) = crate::device_auth_tests::post(
        &app,
        endpoint.request(grdr_wire::device_request::CHECKIN_PATH, &checkin_body, None),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reply_val}");
    let reply_bytes = serde_json::to_vec(&reply_val).unwrap();
    let decoded = grdr_wire::checkin_reply::decode_checkin_reply(&reply_bytes).unwrap();
    assert_eq!(decoded.org_intel_packs.len(), 2);

    // 5. Deleting a pack removes it while preserving its watermark floor against rollback.
    let (st, _, _) = rpc_post_raw(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/DeleteOrgIntelPack",
        &DeleteOrgIntelPackRequest {
            id: "org.block".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = rpc_post_raw(
        &app,
        "/grdr.api.policy.v1alpha1.PolicyService/UpsertOrgIntelPack",
        &UpsertOrgIntelPackRequest {
            signed_pack: None.into(),
            id: "org.block".into(),
            version: 1,
            expires_at: exp,
            mode: mode_to_proto(Mode::Ask),
            pack: sample.into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);
}

#[tokio::test]
async fn org_intel_cross_tenant_isolation_operator_rejection_and_audit() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-org-intel-isolation-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    crate::fleet_key::ensure_online_keys(&dir);
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let org_b = "org-tenant-b";
    let tok_a = "tok-org-a";
    let tok_b = "tok-org-b";
    let tok_agent = "tok-org-agent";
    let tok_drafter = "tok-org-drafter";
    let tok_gitops_op = "tok-org-intel-gitops-op";
    let security = ServerSecurityConfig {
        api_token: Some("console-fallback".into()),
        operator_token: Some("test-operator-token".into()),
        principal_tokens: std::collections::BTreeMap::from([
            (
                tok_a.to_owned(),
                crate::auth::PrincipalIdentity {
                    principal_id: "acc_alice".into(),
                    tenant_id: crate::auth::DEFAULT_TENANT.into(),
                    plane: crate::auth::AuthPlane::Console,
                    kind: crate::auth::PrincipalKind::Person,
                    roles: vec!["policy-author".into(), "owner".into()],
                    assurance: crate::auth::ConfirmAssertion::ConfirmedIntent,
                },
            ),
            (
                tok_b.to_owned(),
                crate::auth::PrincipalIdentity {
                    principal_id: "acc_bob".into(),
                    tenant_id: org_b.into(),
                    plane: crate::auth::AuthPlane::Console,
                    kind: crate::auth::PrincipalKind::Person,
                    roles: vec!["policy-author".into(), "owner".into()],
                    assurance: crate::auth::ConfirmAssertion::ConfirmedIntent,
                },
            ),
            (
                tok_drafter.to_owned(),
                crate::auth::PrincipalIdentity {
                    principal_id: "acc_drafter".into(),
                    tenant_id: crate::auth::DEFAULT_TENANT.into(),
                    plane: crate::auth::AuthPlane::Console,
                    kind: crate::auth::PrincipalKind::Person,
                    roles: vec!["policy-author".into()],
                    assurance: crate::auth::ConfirmAssertion::ConfirmedIntent,
                },
            ),
            (
                tok_agent.to_owned(),
                crate::auth::PrincipalIdentity {
                    principal_id: "agent:auto".into(),
                    tenant_id: org_b.into(),
                    plane: crate::auth::AuthPlane::Console,
                    kind: crate::auth::PrincipalKind::AgentSession,
                    roles: vec!["policy-author".into()],
                    assurance: crate::auth::ConfirmAssertion::ConfirmedIntent,
                },
            ),
            (
                tok_gitops_op.to_owned(),
                crate::auth::PrincipalIdentity {
                    principal_id: "op_gitops".into(),
                    tenant_id: crate::bff::OPERATOR_TENANT.into(),
                    plane: crate::auth::AuthPlane::Operator,
                    kind: crate::auth::PrincipalKind::ServiceAccount,
                    roles: vec!["gitops-operator".into()],
                    assurance: crate::auth::ConfirmAssertion::ConfirmedIntent,
                },
            ),
        ]),
        ..Default::default()
    };
    let app = routes::build_router_with_security(state.clone(), None, security.clone());
    let operator = routes::build_operator_router_with_security(state.clone(), None, security);
    let mut live_rx = state.live_tx.subscribe();

    let ep_a = crate::device_auth_tests::TestEndpoint::named(&state, "dev-iso-a");
    ep_a.enrol(&app, &state, "host-a").await;
    let ep_b = crate::device_auth_tests::TestEndpoint::named(&state, "dev-iso-b");
    ep_b.enrol(&app, &state, "host-b").await;
    {
        let mut guard = state.inner.write().await;
        guard
            .respond
            .device_orgs
            .insert(ep_b.id.clone(), org_b.to_owned());
    }

    let post_as = |token: &'static str, path: &'static str, body: serde_json::Value| {
        let app = app.clone();
        async move {
            let body_bytes = serde_json::to_vec(&body).unwrap();
            let auth_header = format!("Bearer {token}");
            let src = crate::confirm::test_support::pair_headers(&[
                ("authorization", &auth_header),
                ("content-type", "application/json"),
                ("connect-protocol-version", "1"),
            ]);
            let confirm = crate::confirm::test_support::preview_confirm_headers(
                &app,
                axum::http::Method::POST,
                path,
                &src,
                &body_bytes,
            )
            .await;
            let mut builder = Request::post(path)
                .header(header::AUTHORIZATION, auth_header)
                .header(header::CONTENT_TYPE, "application/json")
                .header("connect-protocol-version", "1");
            for (k, v) in confirm {
                builder = builder.header(k, v);
            }
            let resp = app
                .oneshot(builder.body(Body::from(body_bytes)).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
            (status, val)
        }
    };

    let sample = include_str!("../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json");
    let exp = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(3600))
        .unwrap();

    // 1. Register org A and org B organisation keys and check Packs revision bump; step 7 covers GitOps lock.
    let key_a = grdr_crypto::SigningKeypair::generate().unwrap();
    let key_b = grdr_crypto::SigningKeypair::generate().unwrap();
    let rev_before = state
        .revisions
        .current(grdr_proto::common::CollectionKind::Packs);

    let (st_agent, _) = post_as(
        tok_agent,
        "/grdr.api.policy.v1alpha1.PolicyService/RegisterOrgIntelKey",
        serde_json::to_value(RegisterOrgIntelKeyRequest {
            key: Some(key_to_proto(
                &key_b.public_info_for(&[KeyPurpose::OrgIntelOrganisation]),
            ))
            .into(),
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st_agent, StatusCode::FORBIDDEN);

    let (st_drafter, _) = post_as(
        tok_drafter,
        "/grdr.api.policy.v1alpha1.PolicyService/RegisterOrgIntelKey",
        serde_json::to_value(RegisterOrgIntelKeyRequest {
            key: Some(key_to_proto(
                &key_b.public_info_for(&[KeyPurpose::OrgIntelOrganisation]),
            ))
            .into(),
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert_eq!(
        st_drafter,
        StatusCode::FORBIDDEN,
        "a policy drafter cannot register a signing key"
    );

    let (st, _) = post_as(
        tok_a,
        "/grdr.api.policy.v1alpha1.PolicyService/RegisterOrgIntelKey",
        serde_json::to_value(RegisterOrgIntelKeyRequest {
            key: Some(key_to_proto(
                &key_a.public_info_for(&[KeyPurpose::OrgIntelOrganisation]),
            ))
            .into(),
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rev_after = state
        .revisions
        .current(grdr_proto::common::CollectionKind::Packs);
    assert!(rev_after > rev_before);

    let (st, _) = post_as(
        tok_b,
        "/grdr.api.policy.v1alpha1.PolicyService/RegisterOrgIntelKey",
        serde_json::to_value(RegisterOrgIntelKeyRequest {
            key: Some(key_to_proto(
                &key_b.public_info_for(&[KeyPurpose::OrgIntelOrganisation]),
            ))
            .into(),
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2. Org A uploads a Block pack; Org B uploads its own Ask pack and cannot use Org A's key.
    let pack_a = grdr_intel::sign_org_intel_pack(
        &key_a,
        grdr_intel::OrgIntelPackDraft {
            id: "org.a.only",
            version: 1,
            expires_at: exp,
            mode: Mode::Block,
            signer_role: grdr_intel::OrgIntelSignerRole::Organisation,
            pack: sample,
        },
    )
    .unwrap();
    let (st, _) = post_as(
        tok_a,
        "/grdr.api.policy.v1alpha1.PolicyService/UpsertOrgIntelPack",
        serde_json::to_value(UpsertOrgIntelPackRequest {
            signed_pack: Some(signed_org_intel_pack_to_proto(&pack_a)).into(),
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Org B cannot upload a pack signed by Org A's registered key.
    let (st, _) = post_as(
        tok_b,
        "/grdr.api.policy.v1alpha1.PolicyService/UpsertOrgIntelPack",
        serde_json::to_value(UpsertOrgIntelPackRequest {
            signed_pack: Some(signed_org_intel_pack_to_proto(&pack_a)).into(),
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let pack_b = grdr_intel::sign_org_intel_pack(
        &key_b,
        grdr_intel::OrgIntelPackDraft {
            id: "org.b.only",
            version: 1,
            expires_at: exp,
            mode: Mode::Ask,
            signer_role: grdr_intel::OrgIntelSignerRole::Organisation,
            pack: sample,
        },
    )
    .unwrap();
    let (st, _) = post_as(
        tok_b,
        "/grdr.api.policy.v1alpha1.PolicyService/UpsertOrgIntelPack",
        serde_json::to_value(UpsertOrgIntelPackRequest {
            signed_pack: Some(signed_org_intel_pack_to_proto(&pack_b)).into(),
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 3. List and Delete are strictly isolated by tenant.
    let (st, list_a) = post_as(
        tok_a,
        "/grdr.api.policy.v1alpha1.PolicyService/ListOrgIntelPacks",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ids_a: Vec<&str> = list_a["packs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert_eq!(ids_a, vec!["org.a.only"]);

    let (st, list_b) = post_as(
        tok_b,
        "/grdr.api.policy.v1alpha1.PolicyService/ListOrgIntelPacks",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ids_b: Vec<&str> = list_b["packs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert_eq!(ids_b, vec!["org.b.only"]);

    let (st, _) = post_as(
        tok_b,
        "/grdr.api.policy.v1alpha1.PolicyService/DeleteOrgIntelPack",
        serde_json::to_value(DeleteOrgIntelPackRequest {
            id: "org.a.only".into(),
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 4. Device check-in delivers only the device's own organisation packs.
    let checkin_body = serde_json::json!({ "hostname": "host" });
    let (st, reply_a) = crate::device_auth_tests::post(
        &app,
        ep_a.request(grdr_wire::device_request::CHECKIN_PATH, &checkin_body, None),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let decoded_a =
        grdr_wire::checkin_reply::decode_checkin_reply(&serde_json::to_vec(&reply_a).unwrap())
            .unwrap();
    let check_ids_a: Vec<&str> = decoded_a
        .org_intel_packs
        .iter()
        .map(|p| p.id.as_str())
        .collect();
    assert_eq!(check_ids_a, vec!["org.a.only"]);

    let (st, reply_b) = crate::device_auth_tests::post(
        &app,
        ep_b.request(grdr_wire::device_request::CHECKIN_PATH, &checkin_body, None),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let decoded_b =
        grdr_wire::checkin_reply::decode_checkin_reply(&serde_json::to_vec(&reply_b).unwrap())
            .unwrap();
    let check_ids_b: Vec<&str> = decoded_b
        .org_intel_packs
        .iter()
        .map(|p| p.id.as_str())
        .collect();
    assert_eq!(check_ids_b, vec!["org.b.only"]);

    // 5. Audit entries and live events preserve actual caller principal and tenant org_id.
    {
        let guard = state.inner.read().await;
        let bob_audits: Vec<_> = guard
            .audit
            .iter()
            .filter(|a| a.kind.starts_with("org_intel.") && a.org_id.as_deref() == Some(org_b))
            .collect();
        assert!(!bob_audits.is_empty());
        assert!(bob_audits.iter().all(|a| a.actor == "acc_bob"));
        assert!(
            guard
                .audit
                .iter()
                .all(|a| !a.kind.starts_with("org_intel.") || a.actor != "console-operator")
        );
    }
    let mut live_tenants = Vec::new();
    let reader_auth = crate::auth::AuthContext {
        principal_id: "acc_reader".into(),
        tenant_id: org_b.to_owned(),
        plane: crate::auth::AuthPlane::Console,
        kind: crate::auth::PrincipalKind::Person,
        roles: vec!["auditor".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: crate::auth::ConfirmAssertion::None,
    };
    let denied_auth = crate::auth::AuthContext {
        principal_id: "svc_gateway".into(),
        tenant_id: org_b.to_owned(),
        plane: crate::auth::AuthPlane::Console,
        kind: crate::auth::PrincipalKind::ServiceAccount,
        roles: vec!["gateway".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: crate::auth::ConfirmAssertion::None,
    };
    while let Ok(ev) = live_rx.try_recv() {
        if ev.event.topic == "policy.org_intel" {
            assert_eq!(ev.permission, crate::access::perm::POLICY_READ);
            assert!(crate::access::permits(&state, &reader_auth, ev.permission));
            assert!(!crate::access::permits(&state, &denied_auth, ev.permission));
            live_tenants.push(ev.tenant);
        }
    }
    assert!(live_tenants.contains(&crate::auth::DEFAULT_TENANT.to_owned()));
    assert!(live_tenants.contains(&org_b.to_owned()));

    // 6. AuthPlane::Operator is rejected with PermissionDenied on all four RPCs and 401/404 on routers.
    let op_policy_router = crate::rpc::policy_org_intel::policy_routes()
        .layer(axum::Extension(crate::routes::gitops::GitopsStore::new(
            &state,
        )))
        .with_state(state.clone());
    let op_ctx = crate::auth::AuthContext {
        principal_id: "opr_admin".into(),
        tenant_id: crate::bff::OPERATOR_TENANT.into(),
        plane: crate::auth::AuthPlane::Operator,
        kind: crate::auth::PrincipalKind::ServiceAccount,
        roles: vec!["platform-operator".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: crate::auth::ConfirmAssertion::ConfirmedIntent,
    };
    for (path, payload) in [
        (
            "/grdr.api.policy.v1alpha1.PolicyService/ListOrgIntelPacks",
            serde_json::json!({}),
        ),
        (
            "/grdr.api.policy.v1alpha1.PolicyService/UpsertOrgIntelPack",
            serde_json::json!({}),
        ),
        (
            "/grdr.api.policy.v1alpha1.PolicyService/DeleteOrgIntelPack",
            serde_json::json!({ "id": "org.a.only" }),
        ),
        (
            "/grdr.api.policy.v1alpha1.PolicyService/RegisterOrgIntelKey",
            serde_json::json!({}),
        ),
    ] {
        let mut req = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header("connect-protocol-version", "1")
            .body(Body::from(serde_json::to_vec(&payload).unwrap()))
            .unwrap();
        req.extensions_mut().insert(op_ctx.clone());
        let resp = op_policy_router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "path {path}");
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(val["code"], "permission_denied", "path {path}: {val}");

        let op_resp = operator
            .clone()
            .oneshot(
                Request::post(path)
                    .header(header::AUTHORIZATION, "Bearer test-operator-token")
                    .header("x-grdr-confirm", "confirmed")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("connect-protocol-version", "1")
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            op_resp.status(),
            StatusCode::NOT_FOUND,
            "operator router {path}"
        );
    }

    // 7. Engaging a GitOps lock rejects RegisterOrgIntelKey, UpsertOrgIntelPack, and DeleteOrgIntelPack
    // with PRECONDITION_FAILED / GITOPS_LOCKED even for confirmed admins, while ListOrgIntelPacks stays open.
    let key_locked = grdr_crypto::SigningKeypair::generate().unwrap();
    let reg_locked_req = serde_json::to_value(RegisterOrgIntelKeyRequest {
        key: Some(key_to_proto(
            &key_locked.public_info_for(&[KeyPurpose::OrgIntelOrganisation]),
        ))
        .into(),
        ..Default::default()
    })
    .unwrap();
    let upsert_locked_req = serde_json::to_value(UpsertOrgIntelPackRequest {
        signed_pack: Some(signed_org_intel_pack_to_proto(&pack_a)).into(),
        ..Default::default()
    })
    .unwrap();
    let delete_locked_req = serde_json::to_value(DeleteOrgIntelPackRequest {
        id: "org.a.only".into(),
        ..Default::default()
    })
    .unwrap();

    let auth_a = format!("Bearer {tok_a}");
    let src_a = crate::confirm::test_support::pair_headers(&[
        ("authorization", &auth_a),
        ("content-type", "application/json"),
        ("connect-protocol-version", "1"),
    ]);
    let mut preconfirmed = Vec::new();
    for (path, payload) in [
        (
            "/grdr.api.policy.v1alpha1.PolicyService/RegisterOrgIntelKey",
            &reg_locked_req,
        ),
        (
            "/grdr.api.policy.v1alpha1.PolicyService/UpsertOrgIntelPack",
            &upsert_locked_req,
        ),
        (
            "/grdr.api.policy.v1alpha1.PolicyService/DeleteOrgIntelPack",
            &delete_locked_req,
        ),
    ] {
        let bytes = serde_json::to_vec(payload).unwrap();
        let confirm = crate::confirm::test_support::preview_confirm_headers(
            &app,
            axum::http::Method::POST,
            path,
            &src_a,
            &bytes,
        )
        .await;
        assert!(
            !confirm.is_empty(),
            "expected confirmation preview headers before GitOps lock for {path}"
        );
        preconfirmed.push((path, bytes, confirm));
    }

    let rev_before_lock = state
        .revisions
        .current(grdr_proto::common::CollectionKind::Packs);
    let packs_before_lock = state
        .list_org_intel_packs(crate::auth::DEFAULT_TENANT)
        .await
        .unwrap();

    let bind_body = serde_json::to_vec(&serde_json::json!({
        "source": "git",
        "repoUrl": "https://git.example/security-policy",
        "branch": "main",
        "path": "packs/",
        "commit": "c0ffee",
        "signers": [key_a.public_info()],
    }))
    .unwrap();
    let auth_gitops_op = format!("Bearer {tok_gitops_op}");
    let op_src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &auth_gitops_op),
        ("content-type", "application/json"),
    ]);
    let op_confirm = crate::confirm::test_support::preview_confirm_headers(
        &operator,
        axum::http::Method::PUT,
        "/v1/gitops-binding",
        &op_src,
        &bind_body,
    )
    .await;
    let mut bind_req = Request::put("/v1/gitops-binding")
        .header(header::AUTHORIZATION, &auth_gitops_op)
        .header("idempotency-key", "idem-org-intel-gitops-lock")
        .header(header::CONTENT_TYPE, "application/json");
    for (k, v) in op_confirm {
        bind_req = bind_req.header(k, v);
    }
    let bind_resp = operator
        .clone()
        .oneshot(bind_req.body(Body::from(bind_body)).unwrap())
        .await
        .unwrap();
    assert_eq!(bind_resp.status(), StatusCode::OK);

    for (path, bytes, confirm) in preconfirmed {
        let mut req = Request::post(path)
            .header(header::AUTHORIZATION, &auth_a)
            .header(header::CONTENT_TYPE, "application/json")
            .header("connect-protocol-version", "1");
        for (k, v) in confirm {
            req = req.header(k, v);
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::from(bytes)).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::PRECONDITION_FAILED,
            "path {path}"
        );
        let resp_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let val: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(val["code"], "failed_precondition", "path {path}: {val}");
        assert_eq!(
            val["details"][0]["debug"]["reason"], "GITOPS_LOCKED",
            "path {path}: {val}"
        );
    }

    let (st_list_locked, _) = post_as(
        tok_a,
        "/grdr.api.policy.v1alpha1.PolicyService/ListOrgIntelPacks",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st_list_locked, StatusCode::OK);
    assert_eq!(
        state
            .revisions
            .current(grdr_proto::common::CollectionKind::Packs),
        rev_before_lock
    );
    assert_eq!(
        state
            .list_org_intel_packs(crate::auth::DEFAULT_TENANT)
            .await
            .unwrap(),
        packs_before_lock
    );

    drop(app);
    drop(operator);
    drop(op_policy_router);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn org_intel_watermark_blocks_equivocation_deleted_replay_and_cas_conflict() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let tenant = crate::auth::DEFAULT_TENANT;
    let sample_a = include_str!("../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json");
    let sample_b = sample_a.replace("\"1.0.0\"", "\"1.0.1\"");
    let exp = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(3600))
        .unwrap();

    let first = state
        .upsert_org_intel_pack(
            tenant,
            "acc-alice",
            crate::store::org_intel_ops::UpsertOrgIntelPackInput::Draft {
                id: "org.eq".into(),
                version: 1,
                expires_at: exp,
                mode: Mode::Ask,
                pack: sample_a.to_owned(),
            },
            jiff::Timestamp::now(),
        )
        .await
        .unwrap();

    // Same-version idempotent retry succeeds, while different content fails.
    let replay_same = state
        .upsert_org_intel_pack(
            tenant,
            "acc-alice",
            crate::store::org_intel_ops::UpsertOrgIntelPackInput::Signed(first.clone()),
            jiff::Timestamp::now(),
        )
        .await
        .unwrap();
    assert_eq!(replay_same.content_digest(), first.content_digest());

    let err_eq = state
        .upsert_org_intel_pack(
            tenant,
            "acc-alice",
            crate::store::org_intel_ops::UpsertOrgIntelPackInput::Draft {
                id: "org.eq".into(),
                version: 1,
                expires_at: exp,
                mode: Mode::Ask,
                pack: sample_b.clone(),
            },
            jiff::Timestamp::now(),
        )
        .await
        .unwrap_err();
    assert_eq!(err_eq.code, grdr_model::error::CODE_CONFLICT);

    // Deleting version 1 blocks both identical replay and equivocation at version 1.
    state
        .delete_org_intel_pack(tenant, "acc-alice", "org.eq")
        .await
        .unwrap();
    let err_del_same = state
        .upsert_org_intel_pack(
            tenant,
            "acc-alice",
            crate::store::org_intel_ops::UpsertOrgIntelPackInput::Signed(first),
            jiff::Timestamp::now(),
        )
        .await
        .unwrap_err();
    assert_eq!(err_del_same.code, grdr_model::error::CODE_CONFLICT);

    // Version 2 after deletion succeeds.
    let v2 = state
        .upsert_org_intel_pack(
            tenant,
            "acc-alice",
            crate::store::org_intel_ops::UpsertOrgIntelPackInput::Draft {
                id: "org.eq".into(),
                version: 2,
                expires_at: exp,
                mode: Mode::Ask,
                pack: sample_b,
            },
            jiff::Timestamp::now(),
        )
        .await
        .unwrap();
    assert_eq!(v2.version, 2);

    // Failing watermark CAS write must leave the committed v2 pack untouched.
    state.kv.fail_writes_in(Some("org_intel"));
    let err_fail = state
        .upsert_org_intel_pack(
            tenant,
            "acc-alice",
            crate::store::org_intel_ops::UpsertOrgIntelPackInput::Draft {
                id: "org.eq".into(),
                version: 3,
                expires_at: exp,
                mode: Mode::Ask,
                pack: sample_a.to_owned(),
            },
            jiff::Timestamp::now(),
        )
        .await
        .unwrap_err();
    assert_eq!(err_fail.code, grdr_model::error::CODE_STORE_IO);
    state.kv.fail_writes_in(None);
    let active = state.list_org_intel_packs(tenant).await.unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].version, 2);
}

#[tokio::test]
async fn org_intel_live_events_authorize_policy_readers_and_deny_unauthorized_callers() {
    use futures_util::StreamExt as _;
    use grdr_proto::api::overview::{IssueLiveTicketRequest, IssueLiveTicketResponse};

    async fn read_sse_until_marker(resp: axum::response::Response, marker: &str) -> Vec<String> {
        assert_eq!(resp.status(), StatusCode::OK);
        let mut stream = resp.into_body().into_data_stream();
        let mut buf = String::new();
        let mut frames = Vec::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let next = tokio::time::timeout(remaining, stream.next())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "timed out waiting for SSE marker `{marker}`; got {frames:?} (buf={buf:?})"
                    )
                });
            let chunk = next
                .expect("SSE stream ended before marker")
                .expect("SSE chunk read");
            buf.push_str(&String::from_utf8_lossy(&chunk));
            buf = buf.replace("\r\n", "\n");
            while let Some((frame, rest)) = buf.split_once("\n\n") {
                let frame = frame.to_owned();
                let done = frame.contains(marker);
                frames.push(frame);
                buf = rest.to_owned();
                if done {
                    return frames;
                }
            }
        }
    }

    fn console_auth(
        principal_id: &str,
        tenant_id: &str,
        kind: crate::auth::PrincipalKind,
        role: &str,
    ) -> crate::auth::AuthContext {
        crate::auth::AuthContext {
            principal_id: principal_id.into(),
            tenant_id: tenant_id.into(),
            plane: crate::auth::AuthPlane::Console,
            kind,
            roles: vec![role.into()],
            token_scopes: None,
            sponsor: None,
            confirmation: crate::auth::ConfirmAssertion::None,
        }
    }

    fn console_identity(
        principal_id: &str,
        tenant_id: &str,
        kind: crate::auth::PrincipalKind,
        role: &str,
        assurance: crate::auth::ConfirmAssertion,
    ) -> crate::auth::PrincipalIdentity {
        crate::auth::PrincipalIdentity {
            principal_id: principal_id.into(),
            tenant_id: tenant_id.into(),
            plane: crate::auth::AuthPlane::Console,
            kind,
            roles: vec![role.into()],
            assurance,
        }
    }

    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let owner = crate::auth::AuthContext {
        confirmation: crate::auth::ConfirmAssertion::StepUpVerified,
        ..console_auth(
            "acc_owner",
            crate::auth::DEFAULT_TENANT,
            crate::auth::PrincipalKind::Person,
            "owner",
        )
    };
    crate::access::custom_roles::create(
        &state,
        &owner,
        10,
        crate::access::custom_roles::RoleDraft {
            id: "overview-only".into(),
            name: "Overview only".into(),
            summary: "Reads overview without policy.read".into(),
            permissions: vec![crate::access::perm::OVERVIEW_READ.into()],
        },
    )
    .await
    .unwrap();

    let org_b = "org-live-other";
    let tok_author = "tok-live-author";
    let tok_keys = "tok-live-keys";
    let tok_reader = "tok-live-reader";
    let tok_no_policy = "tok-live-overview-only";
    let tok_gateway = "tok-live-gateway";
    let tok_other_org = "tok-live-org-b";
    let security = ServerSecurityConfig {
        principal_tokens: std::collections::BTreeMap::from([
            (
                tok_author.to_owned(),
                console_identity(
                    "acc_author",
                    crate::auth::DEFAULT_TENANT,
                    crate::auth::PrincipalKind::Person,
                    "policy-author",
                    crate::auth::ConfirmAssertion::ConfirmedIntent,
                ),
            ),
            (
                tok_keys.to_owned(),
                console_identity(
                    "acc_keys",
                    crate::auth::DEFAULT_TENANT,
                    crate::auth::PrincipalKind::Person,
                    "owner",
                    crate::auth::ConfirmAssertion::ConfirmedIntent,
                ),
            ),
            (
                tok_reader.to_owned(),
                console_identity(
                    "acc_reader",
                    crate::auth::DEFAULT_TENANT,
                    crate::auth::PrincipalKind::Person,
                    "auditor",
                    crate::auth::ConfirmAssertion::None,
                ),
            ),
            (
                tok_no_policy.to_owned(),
                console_identity(
                    "acc_overview_only",
                    crate::auth::DEFAULT_TENANT,
                    crate::auth::PrincipalKind::Person,
                    "overview-only",
                    crate::auth::ConfirmAssertion::None,
                ),
            ),
            (
                tok_gateway.to_owned(),
                console_identity(
                    "svc_gateway",
                    crate::auth::DEFAULT_TENANT,
                    crate::auth::PrincipalKind::ServiceAccount,
                    "gateway",
                    crate::auth::ConfirmAssertion::None,
                ),
            ),
            (
                tok_other_org.to_owned(),
                console_identity(
                    "acc_org_b",
                    org_b,
                    crate::auth::PrincipalKind::Person,
                    "policy-author",
                    crate::auth::ConfirmAssertion::None,
                ),
            ),
        ]),
        ..Default::default()
    };
    let app = routes::build_router_with_security(state.clone(), None, security);

    let issue_ticket = |token: &'static str| {
        let app = app.clone();
        async move {
            let resp = app
                .oneshot(
                    Request::post("/grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket")
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .header("connect-protocol-version", "1")
                        .body(Body::from(
                            serde_json::to_vec(&IssueLiveTicketRequest::default()).unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, bytes)
        }
    };

    let (st_gw_ticket, _) = issue_ticket(tok_gateway).await;
    assert_eq!(st_gw_ticket, StatusCode::FORBIDDEN);

    let mut tickets = Vec::new();
    for tok in [tok_reader, tok_no_policy, tok_other_org] {
        let (st, bytes) = issue_ticket(tok).await;
        assert_eq!(st, StatusCode::OK, "ticket failed for {tok}");
        let issued: IssueLiveTicketResponse = serde_json::from_slice(&bytes).unwrap();
        tickets.push(issued.ticket);
    }

    let reader_sse = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/grdr.api.overview.v1alpha1.OverviewService/LiveEvents?ticket={}",
                tickets[0]
            ))
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    let overview_only_sse = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/grdr.api.overview.v1alpha1.OverviewService/LiveEvents?ticket={}",
                tickets[1]
            ))
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    let other_org_sse = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/grdr.api.overview.v1alpha1.OverviewService/LiveEvents?ticket={}",
                tickets[2]
            ))
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    let gateway_sse = app
        .clone()
        .oneshot(
            Request::get("/grdr.api.overview.v1alpha1.OverviewService/LiveEvents")
                .header(header::AUTHORIZATION, format!("Bearer {tok_gateway}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let mut live_rx = state.live_tx.subscribe();

    let post_with = |token: &'static str, path: &'static str, body: serde_json::Value| {
        let app = app.clone();
        async move {
            let body_bytes = serde_json::to_vec(&body).unwrap();
            let auth_header = format!("Bearer {token}");
            let src = crate::confirm::test_support::pair_headers(&[
                ("authorization", &auth_header),
                ("content-type", "application/json"),
                ("connect-protocol-version", "1"),
            ]);
            let confirm = crate::confirm::test_support::preview_confirm_headers(
                &app,
                axum::http::Method::POST,
                path,
                &src,
                &body_bytes,
            )
            .await;
            let mut builder = Request::post(path)
                .header(header::AUTHORIZATION, auth_header)
                .header(header::CONTENT_TYPE, "application/json")
                .header("connect-protocol-version", "1");
            for (k, v) in confirm {
                builder = builder.header(k, v);
            }
            let resp = app
                .oneshot(builder.body(Body::from(body_bytes)).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "path {path}");
        }
    };

    let sample = include_str!("../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json");
    let exp = jiff::Timestamp::now()
        .checked_add(jiff::SignedDuration::from_secs(3600))
        .unwrap();
    let org_key = grdr_crypto::SigningKeypair::generate().unwrap();
    post_with(
        tok_keys,
        "/grdr.api.policy.v1alpha1.PolicyService/RegisterOrgIntelKey",
        serde_json::to_value(RegisterOrgIntelKeyRequest {
            key: Some(key_to_proto(
                &org_key.public_info_for(&[KeyPurpose::OrgIntelOrganisation]),
            ))
            .into(),
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    let signed_pack = grdr_intel::sign_org_intel_pack(
        &org_key,
        grdr_intel::OrgIntelPackDraft {
            id: "org.live.auth",
            version: 1,
            expires_at: exp,
            mode: Mode::Block,
            signer_role: grdr_intel::OrgIntelSignerRole::Organisation,
            pack: sample,
        },
    )
    .unwrap();
    post_with(
        tok_author,
        "/grdr.api.policy.v1alpha1.PolicyService/UpsertOrgIntelPack",
        serde_json::to_value(UpsertOrgIntelPackRequest {
            signed_pack: Some(signed_org_intel_pack_to_proto(&signed_pack)).into(),
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    post_with(
        tok_author,
        "/grdr.api.policy.v1alpha1.PolicyService/DeleteOrgIntelPack",
        serde_json::to_value(DeleteOrgIntelPackRequest {
            id: "org.live.auth".into(),
            ..Default::default()
        })
        .unwrap(),
    )
    .await;

    state.emit_live(
        crate::auth::DEFAULT_TENANT,
        crate::access::perm::OVERVIEW_READ,
        "overview.marker",
        "overview-marker".into(),
        None,
    );
    state.emit_live(
        crate::auth::DEFAULT_TENANT,
        crate::access::perm::ACCESS_EVALUATE_ANY,
        "access.marker",
        "gateway-marker".into(),
        None,
    );
    state.emit_live(
        org_b,
        crate::access::perm::OVERVIEW_READ,
        "overview.marker",
        "org-b-marker".into(),
        None,
    );

    let reader_auth = console_auth(
        "acc_reader",
        crate::auth::DEFAULT_TENANT,
        crate::auth::PrincipalKind::Person,
        "auditor",
    );
    let overview_only_auth = console_auth(
        "acc_overview_only",
        crate::auth::DEFAULT_TENANT,
        crate::auth::PrincipalKind::Person,
        "overview-only",
    );
    let gateway_auth = console_auth(
        "svc_gateway",
        crate::auth::DEFAULT_TENANT,
        crate::auth::PrincipalKind::ServiceAccount,
        "gateway",
    );
    let operator_auth = crate::auth::AuthContext {
        principal_id: "opr_admin".into(),
        tenant_id: crate::bff::OPERATOR_TENANT.into(),
        plane: crate::auth::AuthPlane::Operator,
        kind: crate::auth::PrincipalKind::ServiceAccount,
        roles: vec!["platform-operator".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: crate::auth::ConfirmAssertion::None,
    };

    let mut org_intel_events = 0usize;
    while let Ok(ev) = live_rx.try_recv() {
        if ev.event.topic == "policy.org_intel" {
            org_intel_events += 1;
            assert_eq!(ev.permission, crate::access::perm::POLICY_READ);
            assert!(crate::access::permits(&state, &reader_auth, ev.permission));
            assert!(!crate::access::permits(
                &state,
                &overview_only_auth,
                ev.permission
            ));
            assert!(!crate::access::permits(
                &state,
                &gateway_auth,
                ev.permission
            ));
            assert!(!crate::access::permits(
                &state,
                &operator_auth,
                ev.permission
            ));
        }
    }
    assert_eq!(org_intel_events, 3);

    let (reader_frames, overview_frames, gateway_frames, other_org_frames) = tokio::join!(
        read_sse_until_marker(reader_sse, "overview-marker"),
        read_sse_until_marker(overview_only_sse, "overview-marker"),
        read_sse_until_marker(gateway_sse, "gateway-marker"),
        read_sse_until_marker(other_org_sse, "org-b-marker"),
    );

    let reader_org_intel: Vec<&String> = reader_frames
        .iter()
        .filter(|f| f.contains("event: policy.org_intel"))
        .collect();
    assert_eq!(reader_org_intel.len(), 3, "{reader_frames:?}");
    assert!(
        reader_org_intel
            .iter()
            .any(|f| f.contains("Registered org-intel key"))
    );
    assert!(
        reader_org_intel
            .iter()
            .any(|f| f.contains("Updated org-intel pack"))
    );
    assert!(
        reader_org_intel
            .iter()
            .any(|f| f.contains("Deleted org-intel pack"))
    );

    assert!(
        overview_frames
            .iter()
            .all(|f| !f.contains("policy.org_intel") && !f.contains("org-intel")),
        "overview-only role must not receive policy.org_intel events: {overview_frames:?}"
    );
    assert!(
        gateway_frames
            .iter()
            .all(|f| !f.contains("policy.org_intel") && !f.contains("org-intel")),
        "gateway role must not receive policy.org_intel events: {gateway_frames:?}"
    );
    assert!(
        other_org_frames
            .iter()
            .all(|f| !f.contains("policy.org_intel") && !f.contains("org-intel")),
        "other tenant must not receive DEFAULT_TENANT policy.org_intel events: {other_org_frames:?}"
    );
}
