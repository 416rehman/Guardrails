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
    mdm_format_to_proto, mode_to_proto,
};
use grdr_model::{BrowserDlpClass, GrantScope, IdentityMode, MdmFormat, Mode};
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
    CreateRuleRequest, CreateRuleResponse, DeleteRuleRequest, ListBrowserPoliciesResponse,
    ListPacksResponse, ReplayRuleRequest, ReplayRuleResponse, UpdateBrowserPolicyRequest,
    UpdateBrowserPolicyResponse, UpdateRuleModeRequest, UpdateRuleModeResponse, UpdateRuleRequest,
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
use crate::store::{AppState, StorageBackend};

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
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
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

    let state = AppState::init(StorageBackend::Memory, false).unwrap();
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
        ("unknown", Some(json!(99))),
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
    assert_eq!(ingested.accepted, 7);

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
    assert_eq!(detail.attempts.len(), 6);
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
async fn aip158_sealed_pagination_and_aip160_filtering() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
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
    let app = routes::build_router(state, None);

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

    let (st, decided): (_, DecideApprovalResponse) = rpc_post_json(
        &app,
        "/grdr.api.response.v1alpha1.ResponseService/DecideApproval",
        &DecideApprovalRequest {
            id: pending.id,
            approve: true,
            scope: Some(grant_scope_to_proto(GrantScope::Session)),
            note: Some("Verified CI key read".into()),
            actor: Some("tester".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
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
    let mut state = AppState::init(StorageBackend::Memory, true).unwrap();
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
    assert_eq!(cfg.installers.len(), 3);

    let (st, created): (_, CreateDeploymentKeyResponse) = rpc_post_json(
        &app,
        "/grdr.api.inventory.v1alpha1.InventoryService/CreateDeploymentKey",
        &CreateDeploymentKeyRequest {
            label: "Finance Pilot".into(),
            wave: "wave-3".into(),
            install_profile: "enforced".into(),
            max_uses: 25,
            ttl_days: 30,
            requires_approval: false,
            readers: Vec::new(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let key = created.key.into_option().unwrap();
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
    assert!(mdm.payload.contains("'join' 'https://grdr.example.test'"));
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
            object_store_dir: dir.join("objects"),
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
            include_content: false,
            limit: 10,
        })
        .unwrap();
    assert_eq!(timeline.rows.len(), 1);

    let agg = state
        .query_lake(&LakeQueryIr::Aggregate {
            retention_class: RetentionClass::Decision,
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
            None,
            Some(dir.join("bucket")),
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
            None,
            Some(dir.join("bucket")),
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
            None,
            Some(dir.join("bucket")),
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
            None,
            Some(existing_bucket),
        )
        .unwrap_err()
        .code,
        CODE_STORE_PROFILE_MISMATCH
    );
    let ha_backend = StorageBackend::from_profile_flags(
        ProfileKind::Ha,
        false,
        None,
        Some("postgres://grdr@localhost:5432/grdr".to_owned().into()),
        None,
        Some(dir.join("ha-bucket")),
    )
    .unwrap();
    match &ha_backend {
        StorageBackend::Ha {
            object_store_dir,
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
        object_store_dir: dir.join("s-bucket"),
        state_dir: dir.join("s-state"),
    };
    let secret_ha_dbg = format!("{secret_ha:?}");
    assert!(!secret_ha_dbg.contains("topsecret_pg_pw"));
    assert!(!secret_ha_dbg.contains("qpsecret"));
    assert!(secret_ha_dbg.contains("[REDACTED]"));

    let secret_dist = StorageBackend::Distributed {
        postgres_dsn: "postgres://grdr:topsecret_pg_pw@db.internal:5432/grdr"
            .to_owned()
            .into(),
        nats_url: "nats://natsuser:natspass_secret@nats.internal:4222?token=toksecret".into(),
        object_store_dir: dir.join("d-bucket"),
        state_dir: dir.join("d-state"),
    };
    let secret_dist_dbg = format!("{secret_dist:?}");
    assert!(!secret_dist_dbg.contains("topsecret_pg_pw"));
    assert!(!secret_dist_dbg.contains("natspass_secret"));
    assert!(!secret_dist_dbg.contains("toksecret"));
    assert!(secret_dist_dbg.contains("[REDACTED]"));

    let contract_dir = dir.join("too-new-schema");
    std::fs::create_dir_all(&contract_dir).unwrap();
    let db_path = contract_dir.join("relational.sqlite3");
    const NEXT_EXPAND: grdr_ports::MigrationStep = grdr_ports::MigrationStep {
        version: 8,
        name: "0008_expand_future",
        phase: grdr_ports::MigrationPhase::Expand,
        release: "0.2.0",
        requires: 0,
    };
    const NEXT_CONTRACT: grdr_ports::MigrationStep = grdr_ports::MigrationStep {
        version: 9,
        name: "0009_contract_future",
        phase: grdr_ports::MigrationPhase::Contract,
        release: "0.3.0",
        requires: 8,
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

    let state = AppState::init(StorageBackend::Memory, true).unwrap();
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
