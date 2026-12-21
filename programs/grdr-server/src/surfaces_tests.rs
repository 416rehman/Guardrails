// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use grdr_server_config::BootSettings;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tower::ServiceExt as _;

use grdr_crypto::{SigningKeypair, sha256_digest, sha256_hex};
use grdr_proto::api::overview::{
    ExportAuditJsonlRequest, ExportAuditJsonlResponse, IssueLiveTicketRequest,
    IssueLiveTicketResponse,
};
use grdr_proto::api::surfaces::{
    AdvanceProviderRingRequest, AdvanceProviderRingResponse, ApproveLegalHoldRequest,
    ApproveLegalHoldResponse, ApproveReidentificationRequest, ApproveReidentificationResponse,
    CompleteFirstRunRequest, CompleteFirstRunResponse, CreateLegalHoldRequest,
    CreateLegalHoldResponse, DecideReviewClusterRequest, DecideReviewClusterResponse,
    ExplainReceiptRequest, ExplainReceiptResponse, ExportComplianceArtifactRequest,
    ExportComplianceArtifactResponse, GetComplianceWorkspaceRequest,
    GetComplianceWorkspaceResponse, GetProviderWorkspaceRequest, GetProviderWorkspaceResponse,
    ListReviewQueueRequest, ListReviewQueueResponse, PushGrcEvidenceRequest,
    PushGrcEvidenceResponse, RequestReidentificationRequest, RequestReidentificationResponse,
    SwitchProviderOrgRequest, SwitchProviderOrgResponse, UpdateCompliancePolicyRequest,
};
use grdr_proto::common::CompatOutcomeKind;
use grdr_proto::operator::{
    ApplyConfigRevisionRequest, ApplyConfigRevisionResponse, GetOperatorStateRequest,
    GetOperatorStateResponse, ListDeploymentKeysRequest, ListDeploymentKeysResponse,
    ResetTargetBreakerRequest, ResetTargetBreakerResponse, RollbackConfigRevisionRequest,
    RollbackConfigRevisionResponse, RunBackupDrillRequest, RunBackupDrillResponse,
    RunUpgradePreflightRequest, RunUpgradePreflightResponse, StageConfigRevisionRequest,
    StageConfigRevisionResponse,
};

use crate::auth::{
    AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig, random_csprng_hex,
};
use crate::routes;
use crate::store::{AppState, StorageBackend};

const CONSOLE_TOK: &str = "console-admin-tok-e2e";
pub(crate) const OP_TOK: &str = "operator-admin-tok-e2e";
const OP_STEPUP_TOK: &str = "operator-step-up-tok-e2e";
const ALICE_TOK: &str = "alice-reviewer-tok";
const BOB_TOK: &str = "bob-reviewer-tok";
const CHARLIE_TOK: &str = "charlie-reviewer-tok";
const DPO_STEPUP_TOK: &str = "dpo-step-up-tok";
const TENANT_B_TOK: &str = "tenant-b-admin-tok";

pub(crate) fn test_security() -> ServerSecurityConfig {
    let mut principal_tokens = BTreeMap::new();
    principal_tokens.insert(
        ALICE_TOK.to_owned(),
        PrincipalIdentity {
            principal_id: "alice@acme.example".to_owned(),
            tenant_id: "org-default".to_owned(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: crate::access::builtin_roles_without_response(),
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    for (tok, id) in [
        (BOB_TOK, "bob@acme.example"),
        (CHARLIE_TOK, "charlie@acme.example"),
    ] {
        principal_tokens.insert(
            tok.to_owned(),
            PrincipalIdentity {
                principal_id: id.to_owned(),
                tenant_id: "org-default".to_owned(),
                plane: AuthPlane::Console,
                kind: crate::auth::PrincipalKind::ServiceAccount,
                roles: crate::access::builtin_roles_without_response(),
                assurance: ConfirmAssertion::StepUpVerified,
            },
        );
    }
    principal_tokens.insert(
        DPO_STEPUP_TOK.to_owned(),
        PrincipalIdentity {
            principal_id: "dpo@acme.example".to_owned(),
            tenant_id: "org-default".to_owned(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: crate::access::builtin_roles_without_response(),
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    principal_tokens.insert(
        OP_STEPUP_TOK.to_owned(),
        PrincipalIdentity {
            principal_id: "op-stepup@acme.example".to_owned(),
            tenant_id: "operator-realm".to_owned(),
            plane: AuthPlane::Operator,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["platform-operator".into(), "gitops-operator".into()],
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    principal_tokens.insert(
        TENANT_B_TOK.to_owned(),
        PrincipalIdentity {
            principal_id: "admin@beta.example".to_owned(),
            tenant_id: "org-tenant-b".to_owned(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: crate::access::builtin_roles_without_response(),
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    ServerSecurityConfig {
        api_token: Some(CONSOLE_TOK.into()),
        operator_token: Some(OP_TOK.into()),
        enroll_token: Some("enroll-tok-test".into()),
        allowed_origins: Vec::new(),
        operator_cors_origins: Vec::new(),
        max_body_bytes: 1024 * 1024,
        principal_tokens,
        ..Default::default()
    }
}

/// Applies the most private runtime profile, so a later revision in a test is a widening that
/// needs step-up. A narrowing apply needs none.
async fn narrow_operator_baseline(operator_app: &Router, token: &str) {
    let (st, staged): (_, StageConfigRevisionResponse) = post_json(
        operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        token,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "works-council".into(),
            retention_preset: "default".into(),
            otlp_enabled: false,
            release_channel: "stable".into(),
            summary: "Narrow the runtime profile".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _): (_, ApplyConfigRevisionResponse) = post_json(
        operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        token,
        true,
        &ApplyConfigRevisionRequest {
            revision_id: staged
                .revision
                .into_option()
                .expect("narrowing revision")
                .revision_id,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "a narrowing apply needs no step-up");
}

pub(crate) async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
    app: &Router,
    path: &str,
    token: &str,
    confirm: bool,
    req: &Req,
) -> (StatusCode, Resp) {
    let auth_header = format!("Bearer {token}");
    let body_bytes = serde_json::to_vec(req).unwrap();
    let confirm_hdrs = if confirm {
        let src = crate::confirm::test_support::pair_headers(&[
            ("authorization", &auth_header),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ]);
        crate::confirm::test_support::preview_confirm_headers(
            app,
            axum::http::Method::POST,
            path,
            &src,
            &body_bytes,
        )
        .await
    } else {
        Vec::new()
    };
    let mut builder = Request::post(path)
        .header(header::AUTHORIZATION, auth_header)
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1");
    for (k, v) in confirm_hdrs {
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
            "decode error for {path}: {e}: {}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, parsed)
}

async fn post_raw_json_with_headers<Req: Serialize>(
    app: &Router,
    path: &str,
    token: Option<&str>,
    confirm: bool,
    step_up_header: Option<&str>,
    req: &Req,
) -> (StatusCode, String) {
    let body_bytes = serde_json::to_vec(req).unwrap();
    let confirm_hdrs = if confirm {
        let auth_str = token.map(|t| format!("Bearer {t}")).unwrap_or_default();
        let src = crate::confirm::test_support::pair_headers(&[
            ("authorization", &auth_str),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ]);
        crate::confirm::test_support::preview_confirm_headers(
            app,
            axum::http::Method::POST,
            path,
            &src,
            &body_bytes,
        )
        .await
    } else {
        Vec::new()
    };
    let mut builder = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1");
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    for (k, v) in confirm_hdrs {
        builder = builder.header(k, v);
    }
    if let Some(su) = step_up_header {
        builder = builder.header("x-grdr-step-up", su);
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
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

pub(crate) async fn post_raw_json<Req: Serialize>(
    app: &Router,
    path: &str,
    token: Option<&str>,
    confirm: bool,
    req: &Req,
) -> (StatusCode, String) {
    post_raw_json_with_headers(app, path, token, confirm, None, req).await
}

#[tokio::test]
async fn surfaces_and_operator_rpcs_exercise_live_domains() {
    let state_dir = std::env::temp_dir().join(format!(
        "grdr-surfaces-live-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let releases = state_dir.join("releases");
    std::fs::create_dir_all(&releases).expect("releases folder");
    for version in ["0.3.0", "0.4.0"] {
        std::fs::write(
            releases.join(format!("{version}.json")),
            format!(
                r#"{{"schema_version":"grdr.release-manifest.v1","bundle_version":"{version}","channel":"stable","released_at":"2026-12-01T00:00:00Z","avoid":false,"wire_major":1,"schema_rev":1}}"#
            ),
        )
        .expect("release manifest");
    }
    let mut state = AppState::init(StorageBackend::Disk(state_dir), true).expect("init store");
    state.ephemeral_outbox = true;
    let sec = test_security();
    let console_app = routes::build_console_router_with_security(state.clone(), None, sec.clone());
    let operator_app =
        routes::build_operator_router_with_security(state.clone(), None, sec.clone());

    let (st, queue): (_, ListReviewQueueResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ListReviewQueue",
        CONSOLE_TOK,
        false,
        &ListReviewQueueRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!queue.clusters.is_empty());

    let first_cluster = queue.clusters.first().expect("cluster");
    let (st, why): (_, ExplainReceiptResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ExplainReceipt",
        CONSOLE_TOK,
        false,
        &ExplainReceiptRequest {
            reference: first_cluster.receipt_ref.clone(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !why.explanation
            .into_option()
            .expect("explanation")
            .agent_told
            .is_empty()
    );

    // Exact match only (Hardening 1): short suffix no longer matches.
    let (st_suffix, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ExplainReceipt",
        Some(CONSOLE_TOK),
        false,
        &ExplainReceiptRequest {
            reference: first_cluster
                .receipt_ref
                .chars()
                .rev()
                .take(4)
                .collect::<String>()
                .chars()
                .rev()
                .collect(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_suffix, StatusCode::NOT_FOUND);

    let (st, decided): (_, DecideReviewClusterResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        ALICE_TOK,
        true,
        &DecideReviewClusterRequest {
            id: first_cluster.id.clone(),
            decision: "suppress".into(),
            target_mode: None,
            note: Some("Expected dev test read".into()),
            actor: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(decided.cluster.is_set());

    // Framework titles scope EO 14434 strictly to US federal docs (international keeps AI).
    let (st, comp): (_, GetComplianceWorkspaceResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetComplianceWorkspace",
        CONSOLE_TOK,
        false,
        &GetComplianceWorkspaceRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        comp.frameworks
            .iter()
            .any(|f| f.display_title.contains("EU AI Act"))
    );
    assert!(
        !comp
            .frameworks
            .iter()
            .any(|f| f.display_title.contains("EU SI Act"))
    );

    let (st, oscal): (_, ExportComplianceArtifactResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ExportComplianceArtifact",
        CONSOLE_TOK,
        true,
        &ExportComplianceArtifactRequest {
            format: "oscal-component".into(),
            framework_id: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(oscal.oscal_version, "1.2.3");

    let (st, grc): (_, PushGrcEvidenceResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/PushGrcEvidence",
        CONSOLE_TOK,
        true,
        &PushGrcEvidenceRequest {
            target: "ciso-assistant".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(grc.outbox_state, "queued");

    // Dual-principal legal hold workflow
    let (st, proposed_hold): (_, CreateLegalHoldResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/CreateLegalHold",
        ALICE_TOK,
        true,
        &CreateLegalHoldRequest {
            matter_ref: "MATTER-TEST-9".into(),
            reason: "Preservation check".into(),
            pseudonym_or_session: "prn_alice_01".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hold = proposed_hold.hold.into_option().expect("hold");
    assert_eq!(hold.lifecycle, "pending_quorum");
    assert_eq!(hold.created_by, "alice@acme.example");

    let (st_unstepped_hold, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveLegalHold",
        Some(ALICE_TOK),
        true,
        &ApproveLegalHoldRequest {
            hold_id: hold.hold_id.clone(),
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_unstepped_hold, StatusCode::PRECONDITION_FAILED);

    let (st_bob_hold, pending_hold2): (_, ApproveLegalHoldResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveLegalHold",
        BOB_TOK,
        true,
        &ApproveLegalHoldRequest {
            hold_id: hold.hold_id.clone(),
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_bob_hold, StatusCode::OK);
    assert_eq!(
        pending_hold2
            .hold
            .into_option()
            .expect("1/2 hold")
            .lifecycle,
        "pending_quorum"
    );

    let (st_dup_hold, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveLegalHold",
        Some(BOB_TOK),
        true,
        &ApproveLegalHoldRequest {
            hold_id: hold.hold_id.clone(),
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_dup_hold, StatusCode::BAD_REQUEST);

    let (st_cosign, active_hold): (_, ApproveLegalHoldResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveLegalHold",
        CHARLIE_TOK,
        true,
        &ApproveLegalHoldRequest {
            hold_id: hold.hold_id,
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_cosign, StatusCode::OK);
    assert_eq!(
        active_hold
            .hold
            .into_option()
            .expect("active hold")
            .lifecycle,
        "active"
    );

    let (st_dpo_hold, dpo_hold): (_, CreateLegalHoldResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/CreateLegalHold",
        DPO_STEPUP_TOK,
        true,
        &CreateLegalHoldRequest {
            matter_ref: "MATTER-SELF-CHECK".into(),
            reason: "Creator self check".into(),
            pseudonym_or_session: "prn_alice_01".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_dpo_hold, StatusCode::OK);
    let (st_self_hold, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveLegalHold",
        Some(DPO_STEPUP_TOK),
        true,
        &ApproveLegalHoldRequest {
            hold_id: dpo_hold.hold.into_option().expect("dpo hold").hold_id,
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_self_hold, StatusCode::BAD_REQUEST);

    // Re-identification 2-approver quorum enforced via authenticated principals
    let (st, reid_req): (_, RequestReidentificationResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/RequestReidentification",
        ALICE_TOK,
        true,
        &RequestReidentificationRequest {
            pseudonym_id: "prn_test_01".into(),
            reason: "Verify owner".into(),
            legal_basis: "Art. 6(1)(f)".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let reid_id = reid_req.request.into_option().expect("req").request_id;

    let (st_unstepped_reid, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveReidentification",
        Some(ALICE_TOK),
        true,
        &ApproveReidentificationRequest {
            request_id: reid_id.clone(),
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_unstepped_reid, StatusCode::PRECONDITION_FAILED);

    let (st_bob, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveReidentification",
        Some(BOB_TOK),
        true,
        &ApproveReidentificationRequest {
            request_id: reid_id.clone(),
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_bob, StatusCode::OK);

    let (st_charlie, approved_reid): (_, ApproveReidentificationResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveReidentification",
        CHARLIE_TOK,
        true,
        &ApproveReidentificationRequest {
            request_id: reid_id,
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_charlie, StatusCode::OK);
    assert!(
        approved_reid
            .request
            .into_option()
            .expect("reid")
            .resolved_identity
            .is_some()
    );

    // First-run + per-principal Provider acting-as isolation + Ring promotion
    let (st, fr): (_, CompleteFirstRunResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/CompleteFirstRun",
        CONSOLE_TOK,
        true,
        &CompleteFirstRunRequest {
            profile: "protected".into(),
            confirm_protection: true,
            step_up_enabled: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(fr.first_run.as_option().expect("first_run").confirmed);

    let (st, switched): (_, SwitchProviderOrgResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/SwitchProviderOrg",
        ALICE_TOK,
        true,
        &SwitchProviderOrgRequest {
            org_id: Some("org-acme-core".into()),
            reason: Some("Review queue drill".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(switched.acting_as_org_id.as_deref(), Some("org-acme-core"));

    // Bob must NOT see Alice's acting-as session
    let (st, bob_ws): (_, GetProviderWorkspaceResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetProviderWorkspace",
        BOB_TOK,
        false,
        &GetProviderWorkspaceRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(bob_ws.acting_as_org_id.is_none());

    let (st, promoted_ring): (_, AdvanceProviderRingResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/AdvanceProviderRing",
        CONSOLE_TOK,
        true,
        &AdvanceProviderRingRequest {
            ring: "canary".into(),
            target_version: "1.3.0".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        promoted_ring.ring.as_option().expect("ring").target_version,
        "1.3.0"
    );

    // Live stream ticket (never puts api_token in URL)
    let (st, ticket): (_, IssueLiveTicketResponse) = post_json(
        &console_app,
        "/grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket",
        CONSOLE_TOK,
        false,
        &IssueLiveTicketRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!ticket.ticket.is_empty());

    // Operator Plane isolated router workflows
    narrow_operator_baseline(&operator_app, OP_TOK).await;
    let (st, op_state): (_, GetOperatorStateResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/GetOperatorState",
        OP_TOK,
        false,
        &GetOperatorStateRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let baseline_otlp = op_state
        .runtime_config
        .as_option()
        .expect("cfg")
        .otlp_enabled;

    let (st, staged): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        OP_TOK,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-and-signals".into(),
            privacy_profile: "standard".into(),
            retention_preset: "default".into(),
            otlp_enabled: baseline_otlp,
            release_channel: "canary".into(),
            summary: "Enable telemetry signals".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rev_id = staged.revision.into_option().expect("staged").revision_id;

    let (st_no_stepup, _) = post_raw_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        Some(OP_TOK),
        true,
        &ApplyConfigRevisionRequest {
            revision_id: rev_id.clone(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_no_stepup, StatusCode::FORBIDDEN);

    let (st, applied): (_, ApplyConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        OP_STEPUP_TOK,
        true,
        &ApplyConfigRevisionRequest {
            revision_id: rev_id,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        applied
            .runtime_config
            .into_option()
            .expect("cfg")
            .capture_level,
        "metadata-and-signals"
    );

    let (st, rolled): (_, RollbackConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/RollbackConfigRevision",
        OP_TOK,
        true,
        &RollbackConfigRevisionRequest {
            target_revision_id: None,
            reason: "Revert baseline".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        rolled
            .runtime_config
            .into_option()
            .expect("cfg")
            .capture_level,
        "metadata-only"
    );

    let (st, otlp_off_staged): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        OP_TOK,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "standard".into(),
            retention_preset: "default".into(),
            otlp_enabled: false,
            release_channel: "stable".into(),
            summary: "Disable OTLP telemetry export".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let otlp_off_id = otlp_off_staged
        .revision
        .into_option()
        .expect("otlp off")
        .revision_id;

    // Standard privacy widens the works-council baseline, so this apply needs step-up.
    let (st, otlp_off_applied): (_, ApplyConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        OP_STEPUP_TOK,
        true,
        &ApplyConfigRevisionRequest {
            revision_id: otlp_off_id.clone(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !otlp_off_applied
            .runtime_config
            .into_option()
            .expect("cfg")
            .otlp_enabled
    );

    let (st, otlp_staged): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        OP_TOK,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "standard".into(),
            retention_preset: "default".into(),
            otlp_enabled: true,
            release_channel: "stable".into(),
            summary: "Enable OTLP telemetry export".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let otlp_rev_id = otlp_staged
        .revision
        .into_option()
        .expect("otlp staged")
        .revision_id;

    let (st_no_stepup, _) = post_raw_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        Some(OP_TOK),
        true,
        &ApplyConfigRevisionRequest {
            revision_id: otlp_rev_id.clone(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_no_stepup, StatusCode::FORBIDDEN);

    let (st, otlp_applied): (_, ApplyConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        OP_STEPUP_TOK,
        true,
        &ApplyConfigRevisionRequest {
            revision_id: otlp_rev_id.clone(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        otlp_applied
            .runtime_config
            .into_option()
            .expect("cfg")
            .otlp_enabled
    );

    let (st, otlp_disabled): (_, RollbackConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/RollbackConfigRevision",
        OP_TOK,
        true,
        &RollbackConfigRevisionRequest {
            target_revision_id: Some(otlp_off_id.clone()),
            reason: "Disable OTLP export".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !otlp_disabled
            .runtime_config
            .into_option()
            .expect("cfg")
            .otlp_enabled
    );

    let (st_rb_no_stepup, _) = post_raw_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/RollbackConfigRevision",
        Some(OP_TOK),
        true,
        &RollbackConfigRevisionRequest {
            target_revision_id: Some(otlp_rev_id.clone()),
            reason: "Restore OTLP enabled revision without step-up".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_rb_no_stepup, StatusCode::FORBIDDEN);

    let (st, otlp_restored): (_, RollbackConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/RollbackConfigRevision",
        OP_STEPUP_TOK,
        true,
        &RollbackConfigRevisionRequest {
            target_revision_id: Some(otlp_rev_id),
            reason: "Restore OTLP enabled revision with step-up".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        otlp_restored
            .runtime_config
            .into_option()
            .expect("cfg")
            .otlp_enabled
    );
    let _ = (baseline_otlp, otlp_off_id);

    let (st, preflight): (_, RunUpgradePreflightResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/RunUpgradePreflight",
        OP_TOK,
        true,
        &RunUpgradePreflightRequest {
            target_version: "0.3.0".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(preflight.overall_compatible);
    assert!(
        preflight
            .preflight_matrix
            .iter()
            .any(|row| row.component == "upgrade-path"
                && row.status == CompatOutcomeKind::Compatible)
    );
    assert!(preflight.preflight_matrix.iter().any(
        |row| row.component == "manifest-compat" && row.status == CompatOutcomeKind::Compatible
    ));

    let (st, bad_jump): (_, RunUpgradePreflightResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/RunUpgradePreflight",
        OP_TOK,
        true,
        &RunUpgradePreflightRequest {
            target_version: "0.4.0".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!bad_jump.overall_compatible);
    let jump_row = bad_jump
        .preflight_matrix
        .iter()
        .find(|row| row.component == "upgrade-path")
        .expect("upgrade-path row present");
    assert_eq!(jump_row.status, CompatOutcomeKind::Incompatible);
    assert!(jump_row.remediation.contains("0.1.0 -> 0.3.0 -> 0.4.0"));

    let (st, beta_staged): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        OP_TOK,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "standard".into(),
            retention_preset: "default".into(),
            otlp_enabled: false,
            release_channel: "beta".into(),
            summary: "Stage canonical beta channel from lifecycle.toml".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        beta_staged
            .revision
            .into_option()
            .expect("staged")
            .config
            .into_option()
            .expect("cfg")
            .release_channel,
        "beta"
    );

    let (st, reset): (_, ResetTargetBreakerResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ResetTargetBreaker",
        OP_TOK,
        true,
        &ResetTargetBreakerRequest {
            target_id: "target-relational".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        reset.target.into_option().expect("target").circuit_state,
        "closed"
    );

    let (st, otlp_reset): (_, ResetTargetBreakerResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ResetTargetBreaker",
        OP_TOK,
        true,
        &ResetTargetBreakerRequest {
            target_id: "target-otlp-fanout".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        otlp_reset.target.into_option().expect("otlp").circuit_state,
        "closed"
    );

    let (st, disable_staged): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        OP_TOK,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "standard".into(),
            retention_preset: "default".into(),
            otlp_enabled: false,
            release_channel: "stable".into(),
            summary: "Disable OTLP to verify probe half-open degradation".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let disable_id = disable_staged
        .revision
        .into_option()
        .expect("disable staged")
        .revision_id;
    let (st, _): (_, ApplyConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        OP_TOK,
        true,
        &ApplyConfigRevisionRequest {
            revision_id: disable_id,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, otlp_degraded): (_, ResetTargetBreakerResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ResetTargetBreaker",
        OP_TOK,
        true,
        &ResetTargetBreakerRequest {
            target_id: "target-otlp-fanout".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        otlp_degraded
            .target
            .into_option()
            .expect("otlp")
            .circuit_state,
        "half_open"
    );

    let (st, drill): (_, RunBackupDrillResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
        OP_TOK,
        true,
        &RunBackupDrillRequest {
            kind: "backup".into(),
            note: Some("Pre-upgrade verification".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(drill.drill.into_option().expect("drill").kind, "backup");
}

#[tokio::test]
async fn security_planes_fail_closed_and_block_downgrades() {
    let state = AppState::init(StorageBackend::Memory, true).expect("init store");
    let boot = BootSettings::load(None, &|_| None, &crate::boot_config::verify_boot_file_trust)
        .unwrap()
        .resolve()
        .unwrap();
    let tokens = boot
        .resolve_tokens(
            Some(CONSOLE_TOK.to_owned().into()),
            Some(OP_TOK.to_owned().into()),
            None,
            &crate::boot_config::verify_boot_file_trust,
        )
        .unwrap();
    let sec = ServerSecurityConfig {
        api_token: tokens.api.map(crate::auth::SecretToken::from_zeroizing),
        operator_token: tokens
            .operator
            .map(crate::auth::SecretToken::from_zeroizing),
        ..test_security()
    };
    let console_app = routes::build_console_router_with_security(state.clone(), None, sec.clone());
    let operator_app =
        routes::build_operator_router_with_security(state.clone(), None, sec.clone());

    // 1. Fail-closed auth on both planes (missing and wrong tokens -> 401)
    let (st, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ListReviewQueue",
        None,
        false,
        &ListReviewQueueRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _) = post_raw_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/GetOperatorState",
        None,
        false,
        &GetOperatorStateRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. D-70 cross-plane token rejection & route isolation
    let (st, _) = post_raw_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/GetOperatorState",
        Some(CONSOLE_TOK),
        false,
        &GetOperatorStateRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ListReviewQueue",
        Some(OP_TOK),
        false,
        &ListReviewQueueRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let op_on_console = console_app
        .clone()
        .oneshot(
            Request::post("/grdr.operator.v1alpha1.OperatorService/GetOperatorState")
                .header(header::AUTHORIZATION, format!("Bearer {CONSOLE_TOK}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(op_on_console.status(), StatusCode::NOT_FOUND);

    let (status, _) = post_raw_json(
        &operator_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ListReviewQueue",
        Some(OP_TOK),
        false,
        &ListReviewQueueRequest::default(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, denied) = post_raw_json(
        &console_app,
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        Some(TENANT_B_TOK),
        false,
        &serde_json::json!({ "org_id": "org-default", "local_agi_id": "agi_cross" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(denied.contains("another tenant trust domain"));

    // 3. Mutating RunUpgradePreflight rejects GET -> 405 Method Not Allowed
    let preflight_get = operator_app
        .clone()
        .oneshot(
            Request::get(
                "/grdr.operator.v1alpha1.OperatorService/RunUpgradePreflight?encoding=json",
            )
            .header(header::AUTHORIZATION, format!("Bearer {OP_TOK}"))
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(preflight_get.status(), StatusCode::METHOD_NOT_ALLOWED);

    // 3b. Legacy release channel names outside lifecycle.toml are rejected cleanly.
    for legacy in ["broad", "edge"] {
        let (st_chan, _) = post_raw_json(
            &operator_app,
            "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
            Some(OP_TOK),
            true,
            &StageConfigRevisionRequest {
                capture_level: "metadata-only".into(),
                privacy_profile: "standard".into(),
                retention_preset: "default".into(),
                otlp_enabled: false,
                release_channel: legacy.into(),
                summary: "Reject non-canonical release channel".into(),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(st_chan, StatusCode::BAD_REQUEST, "channel={legacy}");
    }

    // 4. AdvanceProviderRing rejects downward rollback (1.2.0 -> 0.0.1)
    let (st_down, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/AdvanceProviderRing",
        Some(CONSOLE_TOK),
        true,
        &AdvanceProviderRingRequest {
            ring: "canary".into(),
            target_version: "0.0.1".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_down, StatusCode::BAD_REQUEST);

    // 5. Locked rule promotion via DecideReviewCluster is rejected explicitly
    let (_, queue): (_, ListReviewQueueResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ListReviewQueue",
        CONSOLE_TOK,
        false,
        &ListReviewQueueRequest::default(),
    )
    .await;
    let locked_cluster = queue
        .clusters
        .iter()
        .find(|c| c.rule_id == "essentials.agent-control-files")
        .expect("locked cluster");
    let (st_lock, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        Some(CONSOLE_TOK),
        true,
        &DecideReviewClusterRequest {
            id: locked_cluster.id.clone(),
            decision: "promote".into(),
            target_mode: Some("watch".into()),
            note: None,
            actor: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_lock, StatusCode::BAD_REQUEST);

    // 6. Works-council downgrade to standard rejected without step-up
    let (st_wc, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
        Some(CONSOLE_TOK),
        true,
        &UpdateCompliancePolicyRequest {
            privacy_profile: "works-council".into(),
            presets: vec!["default".into()],
            override_legal_basis: None,
            capture_level: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_wc, StatusCode::OK);

    let (st_downgrade, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
        Some(CONSOLE_TOK),
        true,
        &UpdateCompliancePolicyRequest {
            privacy_profile: "standard".into(),
            presets: vec!["default".into()],
            override_legal_basis: None,
            capture_level: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_downgrade, StatusCode::BAD_REQUEST);

    // 7. Static `X-Grdr-Step-Up: verified` MUST NOT bypass step-up (neither ConfirmedIntent nor admin)
    let (st_alice_spoof, _) = post_raw_json_with_headers(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
        Some(ALICE_TOK),
        true,
        Some("verified"),
        &UpdateCompliancePolicyRequest {
            privacy_profile: "standard".into(),
            presets: vec!["default".into()],
            override_legal_basis: Some("Legal Art. 6(1)(c)".into()),
            capture_level: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_alice_spoof, StatusCode::BAD_REQUEST);

    let (st_admin_spoof, _) = post_raw_json_with_headers(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
        Some(CONSOLE_TOK),
        true,
        Some("verified"),
        &UpdateCompliancePolicyRequest {
            privacy_profile: "standard".into(),
            presets: vec!["default".into()],
            override_legal_basis: Some("Legal Art. 6(1)(c)".into()),
            capture_level: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_admin_spoof, StatusCode::BAD_REQUEST);

    // StepUpVerified principal succeeds cleanly without static header spoof
    let (st_dpo_ok, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
        Some(DPO_STEPUP_TOK),
        true,
        &UpdateCompliancePolicyRequest {
            privacy_profile: "standard".into(),
            presets: vec!["default".into()],
            override_legal_basis: Some("DPO approved review".into()),
            capture_level: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_dpo_ok, StatusCode::OK);

    // 8. Tenant isolation across Reidentification, Disclosures, Legal Holds, and Review Overrides
    let (st, reid_a): (_, RequestReidentificationResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/RequestReidentification",
        ALICE_TOK,
        true,
        &RequestReidentificationRequest {
            pseudonym_id: "prn_iso_a".into(),
            reason: "Tenant A incident".into(),
            legal_basis: "Art. 6(1)(f)".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let reid_a_id = reid_a.request.into_option().expect("reid_a").request_id;

    let (st_cross_reid, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveReidentification",
        Some(TENANT_B_TOK),
        true,
        &ApproveReidentificationRequest {
            request_id: reid_a_id.clone(),
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_cross_reid, StatusCode::NOT_FOUND);

    let (st, comp_b): (_, GetComplianceWorkspaceResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetComplianceWorkspace",
        TENANT_B_TOK,
        false,
        &GetComplianceWorkspaceRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !comp_b
            .reid_requests
            .iter()
            .any(|r| r.request_id == reid_a_id)
    );
    assert!(
        !comp_b
            .disclosures
            .iter()
            .any(|d| d.target_ref == "Standard")
    );

    let (st, _) = post_json::<_, DecideReviewClusterResponse>(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        ALICE_TOK,
        true,
        &DecideReviewClusterRequest {
            id: locked_cluster.id.clone(),
            decision: "suppress".into(),
            target_mode: None,
            note: Some("Tenant A note".into()),
            actor: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, queue_b): (_, ListReviewQueueResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ListReviewQueue",
        TENANT_B_TOK,
        false,
        &ListReviewQueueRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !queue_b.clusters.iter().any(|c| c.id == locked_cluster.id),
        "tenant b must not see tenant a review clusters"
    );

    let (st_cross_decide, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        Some(TENANT_B_TOK),
        true,
        &DecideReviewClusterRequest {
            id: locked_cluster.id.clone(),
            decision: "suppress".into(),
            target_mode: None,
            note: Some("Cross-tenant override attempt".into()),
            actor: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_cross_decide, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn persistence_roundtrip_compliance_honesty_and_csprng_work() {
    // 1. CSPRNG bearer tokens & single-use live tickets emit full-entropy distinct hex values
    let tok1 = random_csprng_hex("grdr.test", b"test").expect("token1");
    let tok2 = random_csprng_hex("grdr.test", b"test").expect("token2");
    assert_eq!(tok1.len(), 64);
    assert_eq!(tok2.len(), 64);
    assert_ne!(tok1, tok2);
    assert!(tok1.chars().all(|c| c.is_ascii_hexdigit()));

    // 2. Empty unseeded store reports real `not-met` compliance evidence and AL0 assurance
    let mut empty_state = AppState::init(StorageBackend::Memory, false).expect("init empty");
    empty_state.ephemeral_outbox = true;
    let sec = test_security();
    let empty_console =
        routes::build_console_router_with_security(empty_state.clone(), None, sec.clone());
    let (st, empty_comp): (_, GetComplianceWorkspaceResponse) = post_json(
        &empty_console,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetComplianceWorkspace",
        CONSOLE_TOK,
        false,
        &GetComplianceWorkspaceRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!empty_comp.evidence_items.is_empty());
    assert!(
        empty_comp
            .evidence_items
            .iter()
            .all(|e| e.result == "not-met")
    );

    let (st, grc_empty): (_, PushGrcEvidenceResponse) = post_json(
        &empty_console,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/PushGrcEvidence",
        CONSOLE_TOK,
        true,
        &PushGrcEvidenceRequest {
            target: "ciso-assistant".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(grc_empty.payload_preview.contains("\"AL0\""));

    let (st, ticket1): (_, IssueLiveTicketResponse) = post_json(
        &empty_console,
        "/grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket",
        CONSOLE_TOK,
        false,
        &IssueLiveTicketRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, ticket2): (_, IssueLiveTicketResponse) = post_json(
        &empty_console,
        "/grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket",
        CONSOLE_TOK,
        false,
        &IssueLiveTicketRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_ne!(ticket1.ticket, ticket2.ticket);
    assert_eq!(ticket1.ticket.len(), 64);
    assert!(empty_state.consume_live_ticket(&ticket1.ticket).is_some());
    assert!(empty_state.consume_live_ticket(&ticket1.ticket).is_none());

    // 3. Disk persistence preserves StoreData.surfaces across reopen
    let dir = std::env::temp_dir().join(format!(
        "grdr-surfaces-sqlite-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let hold_id;
    let rev_id;
    {
        let disk_state =
            AppState::init(StorageBackend::Disk(dir.clone()), true).expect("disk init");
        let console_app =
            routes::build_console_router_with_security(disk_state.clone(), None, sec.clone());
        let operator_app =
            routes::build_operator_router_with_security(disk_state, None, sec.clone());

        let (st, proposed): (_, CreateLegalHoldResponse) = post_json(
            &console_app,
            "/grdr.api.surfaces.v1alpha1.SurfaceService/CreateLegalHold",
            ALICE_TOK,
            true,
            &CreateLegalHoldRequest {
                matter_ref: "MATTER-DISK-01".into(),
                reason: "Disk persistence test".into(),
                pseudonym_or_session: "prn_disk_01".into(),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        hold_id = proposed.hold.into_option().expect("hold").hold_id;

        let (st, staged): (_, StageConfigRevisionResponse) = post_json(
            &operator_app,
            "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
            OP_TOK,
            true,
            &StageConfigRevisionRequest {
                capture_level: "metadata-and-signals".into(),
                privacy_profile: "standard".into(),
                retention_preset: "default".into(),
                otlp_enabled: false,
                release_channel: "canary".into(),
                summary: "Disk persisted revision".into(),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        rev_id = staged.revision.into_option().expect("rev").revision_id;
    }

    {
        let reopened = AppState::init(StorageBackend::Disk(dir.clone()), false).expect("reopen");
        let console_app =
            routes::build_console_router_with_security(reopened.clone(), None, sec.clone());
        let operator_app = routes::build_operator_router_with_security(reopened, None, sec);

        let (st, comp): (_, GetComplianceWorkspaceResponse) = post_json(
            &console_app,
            "/grdr.api.surfaces.v1alpha1.SurfaceService/GetComplianceWorkspace",
            CONSOLE_TOK,
            false,
            &GetComplianceWorkspaceRequest::default(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(comp.legal_holds.iter().any(|h| h.hold_id == hold_id));

        let (st, op): (_, GetOperatorStateResponse) = post_json(
            &operator_app,
            "/grdr.operator.v1alpha1.OperatorService/GetOperatorState",
            OP_TOK,
            false,
            &GetOperatorStateRequest::default(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(op.revisions.iter().any(|r| r.revision_id == rev_id));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn operator_rpcs_do_not_read_or_mutate_customer_stores_or_audit_exports() {
    let state = AppState::init(StorageBackend::Memory, true).expect("init store");
    let sec = test_security();
    let console_app = routes::build_console_router_with_security(state.clone(), None, sec.clone());
    let operator_app =
        routes::build_operator_router_with_security(state.clone(), None, sec.clone());

    let (
        privacy_before,
        compliance_before,
        devices_before,
        receipts_before,
        otlp_before,
        audit_before,
        audit_snap_before,
    ) = {
        let guard = state.inner.read().await;
        (
            guard.privacy.clone(),
            guard.surfaces.compliance_by_org.clone(),
            guard.devices.clone(),
            guard.receipts.clone(),
            guard.otlp_config.clone(),
            guard.audit.clone(),
            state.audit_snapshot(&guard).expect("audit snapshot"),
        )
    };
    let (st, audit_export_before): (_, ExportAuditJsonlResponse) = post_json(
        &console_app,
        "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
        CONSOLE_TOK,
        false,
        &ExportAuditJsonlRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let rev_priv_before = state
        .revisions
        .current(grdr_proto::common::CollectionKind::PrivacyConfig);
    let rev_audit_before = state
        .revisions
        .current(grdr_proto::common::CollectionKind::AuditEvents);

    let (st, keys_resp): (_, ListDeploymentKeysResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ListDeploymentKeys",
        OP_TOK,
        false,
        &ListDeploymentKeysRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!keys_resp.keys.is_empty());

    let (st, staged_wc): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        OP_TOK,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-and-signals".into(),
            privacy_profile: "works-council".into(),
            retention_preset: "default".into(),
            otlp_enabled: true,
            release_channel: "canary".into(),
            summary: "Stage operator works-council and OTLP config".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rev_wc_id = staged_wc
        .revision
        .into_option()
        .expect("wc revision")
        .revision_id;

    let (st, applied_wc): (_, ApplyConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        OP_STEPUP_TOK,
        true,
        &ApplyConfigRevisionRequest {
            revision_id: rev_wc_id,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        applied_wc
            .runtime_config
            .into_option()
            .expect("cfg")
            .privacy_profile,
        "works-council"
    );
    {
        // D-11: the applied operator narrowing is the tenant's effective ceiling, while the
        // tenant's own stored setting is left untouched.
        let guard = state.inner.read().await;
        assert_eq!(guard.privacy, privacy_before);
        let effective = guard.effective_privacy_for(crate::auth::DEFAULT_TENANT);
        assert_eq!(
            effective.identity_mode,
            grdr_model::IdentityMode::Pseudonymous
        );
        assert!(!effective.user_risk_scoring);
        if let Some(comp) = guard.effective_compliance_for(crate::auth::DEFAULT_TENANT) {
            assert_eq!(
                comp.privacy_profile,
                grdr_comply::PrivacyCeilingProfile::WorksCouncil
            );
        }
    }
    assert_eq!(
        state
            .privacy_config_for(crate::auth::DEFAULT_TENANT)
            .await
            .identity_mode,
        grdr_model::IdentityMode::Pseudonymous
    );
    assert!(
        state
            .revisions
            .current(grdr_proto::common::CollectionKind::PrivacyConfig)
            != rev_priv_before,
        "tenant privacy readers are told the effective value changed"
    );

    let (st, staged_std): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        OP_TOK,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "standard".into(),
            retention_preset: "default".into(),
            otlp_enabled: false,
            release_channel: "stable".into(),
            summary: "Stage operator standard config".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rev_std_id = staged_std
        .revision
        .into_option()
        .expect("std revision")
        .revision_id;

    let (st, _): (_, ApplyConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        OP_STEPUP_TOK,
        true,
        &ApplyConfigRevisionRequest {
            revision_id: rev_std_id,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _): (_, RollbackConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/RollbackConfigRevision",
        OP_STEPUP_TOK,
        true,
        &RollbackConfigRevisionRequest {
            target_revision_id: None,
            reason: "Verify isolated rollback".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, drill): (_, RunBackupDrillResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
        OP_TOK,
        true,
        &RunBackupDrillRequest {
            kind: "backup".into(),
            note: Some("Operator metadata drill".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(drill.drill.into_option().expect("drill").record_count > 0);

    let (st, restore): (_, serde_json::Value) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
        OP_TOK,
        true,
        &RunBackupDrillRequest {
            kind: "restore".into(),
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_ne!(
        st,
        StatusCode::OK,
        "a restore drill is never reported as passed"
    );
    assert!(restore.to_string().contains("GRDR-OPERATOR-0002"));

    {
        let guard = state.inner.read().await;
        assert_eq!(guard.privacy, privacy_before);
        assert_eq!(guard.surfaces.compliance_by_org, compliance_before);
        assert_eq!(guard.devices, devices_before);
        assert_eq!(guard.receipts, receipts_before);
        assert_eq!(guard.otlp_config, otlp_before);
        assert_eq!(guard.audit, audit_before);
        assert_eq!(
            state.audit_snapshot(&guard).expect("audit snapshot"),
            audit_snap_before
        );
    }

    assert_eq!(
        state
            .revisions
            .current(grdr_proto::common::CollectionKind::AuditEvents),
        rev_audit_before
    );

    let (st, audit_export_after): (_, ExportAuditJsonlResponse) = post_json(
        &console_app,
        "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
        CONSOLE_TOK,
        false,
        &ExportAuditJsonlRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(audit_export_after.payload, audit_export_before.payload);

    let op_audit = state
        .operator_audit_entries()
        .expect("verified operator ledger");
    assert!(op_audit.iter().any(|e| e.kind == "operator.config.staged"));
    assert!(op_audit.iter().any(|e| e.kind == "operator.config.applied"));
    assert!(
        op_audit
            .iter()
            .any(|e| e.kind == "operator.config.rolled_back")
    );
    assert!(op_audit.iter().any(|e| e.kind == "operator.drill.backup"));

    let (st, listed): (_, grdr_proto::operator::ListOperatorAuditResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorPlaneService/ListOperatorAudit",
        OP_TOK,
        false,
        &grdr_proto::operator::ListOperatorAuditRequest {
            page_size: 2,
            page_token: String::new(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(listed.entries.len(), 2);
    assert_eq!(
        listed.entries[0].entry_id,
        op_audit.first().unwrap().id,
        "newest entry first"
    );
    assert!(!listed.entries[0].chain_digest.is_empty());
    let next = listed
        .page_info
        .into_option()
        .expect("page info")
        .next_page_token;
    assert!(!next.is_empty(), "the ledger has more than one page");
    let (st, _) = post_raw_json(
        &console_app,
        "/grdr.operator.v1alpha1.OperatorPlaneService/ListOperatorAudit",
        Some(CONSOLE_TOK),
        false,
        &grdr_proto::operator::ListOperatorAuditRequest {
            page_size: 2,
            page_token: String::new(),
            ..Default::default()
        },
    )
    .await;
    assert_ne!(
        st,
        StatusCode::OK,
        "the console realm has no route to the operator ledger"
    );
    let (st_con_on_op, _) = post_raw_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorPlaneService/ListOperatorAudit",
        Some(CONSOLE_TOK),
        false,
        &grdr_proto::operator::ListOperatorAuditRequest {
            page_size: 2,
            page_token: String::new(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        st_con_on_op,
        StatusCode::UNAUTHORIZED,
        "the operator audit route must reject a console principal"
    );

    // Empty/unseeded customer store must not break operator preflight or backup drill.
    let clean_state = AppState::init(StorageBackend::Memory, false).expect("init unseeded store");
    let clean_operator =
        routes::build_operator_router_with_security(clean_state.clone(), None, test_security());
    let (st, clean_drill): (_, RunBackupDrillResponse) = post_json(
        &clean_operator,
        "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
        OP_TOK,
        true,
        &RunBackupDrillRequest {
            kind: "backup".into(),
            note: Some("Clean operator drill".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(clean_drill.drill.into_option().expect("drill").record_count > 0);
    assert!(
        clean_state
            .inner
            .read()
            .await
            .surfaces
            .compliance_by_org
            .is_empty()
    );
    assert!(clean_state.inner.read().await.audit.is_empty());
}

struct SignedOperatorRequest<'a> {
    path: &'a str,
    if_match: Option<&'a str>,
    sign_method: &'a str,
    sign_path: &'a str,
    sign_if_match: &'a str,
    sign_body: Option<&'a [u8]>,
}

async fn issue_operator_step_up_challenge(app: &Router, token: &str) -> String {
    let resp = app
        .clone()
        .oneshot(
            Request::post("/v1/step-up:challenge")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    json["challenge"]["challenge"]
        .as_str()
        .expect("challenge nonce")
        .to_owned()
}

async fn post_signed_operator_raw<Req: Serialize>(
    app: &Router,
    token: &str,
    principal: &str,
    nonce: &str,
    signer: &SigningKeypair,
    spec: &SignedOperatorRequest<'_>,
    req: &Req,
) -> (StatusCode, String) {
    let body_bytes = serde_json::to_vec(req).unwrap();
    let body_sha256 = sha256_hex(spec.sign_body.unwrap_or(&body_bytes));
    let proof = signer.sign_bytes(
        crate::step_up::STEP_UP_DOMAIN,
        &crate::step_up::proof_payload(
            principal,
            nonce,
            crate::step_up::ProofScope {
                method: spec.sign_method,
                path: spec.sign_path,
                if_match: spec.sign_if_match,
                body_sha256: &body_sha256,
            },
        ),
    );
    let auth_hdr = format!("Bearer {token}");
    let src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &auth_hdr),
        ("content-type", "application/json"),
        ("connect-protocol-version", "1"),
    ]);
    let confirm_hdrs = crate::confirm::test_support::preview_confirm_headers(
        app,
        axum::http::Method::POST,
        spec.path,
        &src,
        &body_bytes,
    )
    .await;
    let mut builder = Request::post(spec.path)
        .header(header::AUTHORIZATION, auth_hdr)
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1")
        .header(crate::step_up::CHALLENGE_HEADER, nonce)
        .header(crate::step_up::PROOF_HEADER, proof);
    for (k, v) in confirm_hdrs {
        builder = builder.header(k, v);
    }
    if let Some(tag) = spec.if_match {
        builder = builder.header(header::IF_MATCH, tag);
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
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn post_signed_operator_apply(
    app: &Router,
    token: &str,
    principal: &str,
    nonce: &str,
    signer: &SigningKeypair,
    req: &ApplyConfigRevisionRequest,
) -> StatusCode {
    let path = "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision";
    post_signed_operator_raw(
        app,
        token,
        principal,
        nonce,
        signer,
        &SignedOperatorRequest {
            path,
            if_match: None,
            sign_method: "POST",
            sign_path: path,
            sign_if_match: "",
            sign_body: None,
        },
        req,
    )
    .await
    .0
}

async fn send_rest_json(
    app: &Router,
    path: &str,
    token: &str,
    idem: &str,
    step_up: Option<(&str, &str)>,
    body: &[u8],
) -> (StatusCode, serde_json::Value) {
    let auth_hdr = format!("Bearer {token}");
    let src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &auth_hdr),
        ("content-type", "application/json"),
    ]);
    let confirm_hdrs = crate::confirm::test_support::preview_confirm_headers(
        app,
        axum::http::Method::POST,
        path,
        &src,
        body,
    )
    .await;
    let mut builder = Request::post(path)
        .header(header::AUTHORIZATION, auth_hdr)
        .header(header::CONTENT_TYPE, "application/json")
        .header("idempotency-key", idem);
    for (k, v) in confirm_hdrs {
        builder = builder.header(k, v);
    }
    if let Some((nonce, proof)) = step_up {
        builder = builder
            .header(crate::step_up::CHALLENGE_HEADER, nonce)
            .header(crate::step_up::PROOF_HEADER, proof);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_vec())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, parsed)
}

#[tokio::test]
async fn operator_token_has_strictly_operator_scopes_and_operator_step_up_works_in_realm() {
    let op_key = SigningKeypair::from_seed(sha256_digest(b"op-su-key"));
    let con_key = SigningKeypair::from_seed(sha256_digest(b"con-su-key"));
    let op_tok = "op-stepup-principal-tok";
    let ro_tok = "op-readonly-principal-tok";
    let con_tok = "con-stepup-principal-tok";
    let agent_tok = "console-agent-principal-tok";
    let raw = serde_json::json!({
        "schema": "grdr.principals.v1alpha1",
        "principals": [
            {
                "id": "op-su",
                "tenant": "operator-realm",
                "plane": "operator",
                "roles": ["platform-operator"],
                "token_sha256": grdr_crypto::encode_lower_hex(&sha256_digest(op_tok.as_bytes())),
                "step_up_public_key": op_key.public_key_b64(),
            },
            {
                "id": "op-ro",
                "tenant": "operator-realm",
                "plane": "operator",
                "roles": ["platform-observer"],
                "token_sha256": grdr_crypto::encode_lower_hex(&sha256_digest(ro_tok.as_bytes())),
            },
            {
                "id": "con-su",
                "tenant": "org-default",
                "plane": "console",
                "roles": ["policy-author", "policy-approver"],
                "token_sha256": grdr_crypto::encode_lower_hex(&sha256_digest(con_tok.as_bytes())),
                "step_up_public_key": con_key.public_key_b64(),
            },
            {
                "id": "con-viewer",
                "tenant": "org-default",
                "plane": "console",
                "roles": ["auditor"],
                "token_sha256": grdr_crypto::encode_lower_hex(&sha256_digest(agent_tok.as_bytes())),
            }
        ]
    });
    let loaded = crate::principals::parse_principals(&raw.to_string()).expect("parse principals");

    let security = ServerSecurityConfig {
        api_token: Some(CONSOLE_TOK.into()),
        operator_token: Some(OP_TOK.into()),
        enroll_token: Some("enroll-tok-test".into()),
        principal_token_hashes: loaded.by_token_sha256,
        step_up_public_keys: loaded.step_up_public_keys,
        ..Default::default()
    };

    let state = AppState::init(StorageBackend::Memory, true).expect("init store");
    let resolved = crate::auth_principals::resolve_operator_principal(
        &security,
        OP_TOK,
        &axum::http::HeaderMap::new(),
    )
    .expect("resolve operator token");
    assert_eq!(resolved.plane, AuthPlane::Operator);
    assert_eq!(resolved.roles, vec!["platform-operator".to_owned()]);
    for console_permission in [
        "overview.read",
        "keys.read",
        "audit.read",
        "audit.export",
        "policy.draft.write",
        "step_up.request",
    ] {
        assert!(!crate::access::permits(
            &state,
            &resolved,
            console_permission
        ));
    }
    for operator_permission in [
        "deployment.read",
        "setting.write",
        "backup.run",
        "operator_step_up.request",
    ] {
        assert!(crate::access::permits(
            &state,
            &resolved,
            operator_permission
        ));
    }

    let console_app =
        routes::build_console_router_with_security(state.clone(), None, security.clone());
    let operator_app = routes::build_operator_router_with_security(state, None, security);

    // Operator token must not pass Console endpoints.
    for path in [
        "/grdr.api.overview.v1alpha1.OverviewService/ListKeys",
        "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
        "/v1/step-up:challenge",
    ] {
        let (st, _) = post_raw_json(
            &console_app,
            path,
            Some(OP_TOK),
            true,
            &serde_json::json!({}),
        )
        .await;
        assert!(
            matches!(st, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
            "operator token unexpectedly authorized Console {path}: {st}"
        );
    }

    // Read-only operator, Console, agent, and device tokens cannot issue Operator step-up challenges.
    let (st_ro, _) = post_raw_json(
        &operator_app,
        "/v1/step-up:challenge",
        Some(ro_tok),
        false,
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(st_ro, StatusCode::FORBIDDEN);
    for bad_tok in [con_tok, agent_tok, "enroll-tok-test"] {
        let (st_cross, _) = post_raw_json(
            &operator_app,
            "/v1/step-up:challenge",
            Some(bad_tok),
            false,
            &serde_json::json!({}),
        )
        .await;
        assert_eq!(st_cross, StatusCode::UNAUTHORIZED);
    }
    let (st_op_on_console, _) = post_raw_json(
        &console_app,
        "/v1/step-up:challenge",
        Some(op_tok),
        false,
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(st_op_on_console, StatusCode::UNAUTHORIZED);

    // Stage a widening revision (otlp_enabled: true) and verify step-up works strictly inside Operator plane.
    narrow_operator_baseline(&operator_app, op_tok).await;
    let (st, staged): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        op_tok,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "standard".into(),
            retention_preset: "default".into(),
            otlp_enabled: true,
            release_channel: "stable".into(),
            summary: "Test operator step-up".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rev_id = staged.revision.into_option().expect("rev").revision_id;
    let apply_req = ApplyConfigRevisionRequest {
        revision_id: rev_id,
        ..Default::default()
    };
    let apply_path = "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision";
    let rollback_path = "/grdr.operator.v1alpha1.OperatorService/RollbackConfigRevision";

    let (st_no_su, _) =
        post_raw_json(&operator_app, apply_path, Some(op_tok), true, &apply_req).await;
    assert_eq!(st_no_su, StatusCode::FORBIDDEN);

    let nonce = issue_operator_step_up_challenge(&operator_app, op_tok).await;
    let bad_key = SigningKeypair::from_seed(sha256_digest(b"wrong-op-key"));
    assert_eq!(
        post_signed_operator_apply(&operator_app, op_tok, "op-su", &nonce, &bad_key, &apply_req)
            .await,
        StatusCode::FORBIDDEN
    );
    // Reusing the spent nonce with the real key must fail closed.
    assert_eq!(
        post_signed_operator_apply(&operator_app, op_tok, "op-su", &nonce, &op_key, &apply_req)
            .await,
        StatusCode::FORBIDDEN
    );

    // Wrong nonce burns an unspent Operator challenge slot.
    let nonce_burn = issue_operator_step_up_challenge(&operator_app, op_tok).await;
    let unissued_nonce = uuid::Uuid::now_v7().simple().to_string();
    assert_eq!(
        post_signed_operator_apply(
            &operator_app,
            op_tok,
            "op-su",
            &unissued_nonce,
            &op_key,
            &apply_req
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_signed_operator_apply(
            &operator_app,
            op_tok,
            "op-su",
            &nonce_burn,
            &op_key,
            &apply_req
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // Console challenge nonce cannot satisfy Operator ApplyConfigRevision.
    let console_nonce = issue_operator_step_up_challenge(&console_app, con_tok).await;
    assert_eq!(
        post_signed_operator_apply(
            &operator_app,
            op_tok,
            "op-su",
            &console_nonce,
            &op_key,
            &apply_req
        )
        .await,
        StatusCode::FORBIDDEN
    );

    let (st_cur, cur_op_state): (_, GetOperatorStateResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/GetOperatorState",
        op_tok,
        false,
        &GetOperatorStateRequest::default(),
    )
    .await;
    assert_eq!(st_cur, StatusCode::OK);
    let current_op_etag = cur_op_state
        .revision
        .into_option()
        .expect("current op rev")
        .etag;

    // Tampered request binding (method, path, body, If-Match) fails closed.
    for tamper in [
        SignedOperatorRequest {
            path: apply_path,
            if_match: None,
            sign_method: "PUT",
            sign_path: apply_path,
            sign_if_match: "",
            sign_body: None,
        },
        SignedOperatorRequest {
            path: apply_path,
            if_match: None,
            sign_method: "POST",
            sign_path: "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
            sign_if_match: "",
            sign_body: None,
        },
        SignedOperatorRequest {
            path: apply_path,
            if_match: None,
            sign_method: "POST",
            sign_path: apply_path,
            sign_if_match: "",
            sign_body: Some(b"{\"revisionId\":\"tampered\"}"),
        },
        SignedOperatorRequest {
            path: apply_path,
            if_match: Some(current_op_etag.as_str()),
            sign_method: "POST",
            sign_path: apply_path,
            sign_if_match: "",
            sign_body: None,
        },
    ] {
        let fresh = issue_operator_step_up_challenge(&operator_app, op_tok).await;
        let (st_tamper, _) = post_signed_operator_raw(
            &operator_app,
            op_tok,
            "op-su",
            &fresh,
            &op_key,
            &tamper,
            &apply_req,
        )
        .await;
        assert_eq!(st_tamper, StatusCode::FORBIDDEN);
    }

    // Stale If-Match triggers optimistic concurrency failure even with a matching signed scope.
    let stale_nonce = issue_operator_step_up_challenge(&operator_app, op_tok).await;
    let (st_stale, _) = post_signed_operator_raw(
        &operator_app,
        op_tok,
        "op-su",
        &stale_nonce,
        &op_key,
        &SignedOperatorRequest {
            path: apply_path,
            if_match: Some("\"999\""),
            sign_method: "POST",
            sign_path: apply_path,
            sign_if_match: "\"999\"",
            sign_body: None,
        },
        &apply_req,
    )
    .await;
    assert!(matches!(
        st_stale,
        StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT
    ));

    // Genuine Operator step-up applies the widening revision.
    let nonce2 = issue_operator_step_up_challenge(&operator_app, op_tok).await;
    assert_eq!(
        post_signed_operator_apply(&operator_app, op_tok, "op-su", &nonce2, &op_key, &apply_req)
            .await,
        StatusCode::OK
    );

    // Operator step-up nonce cannot approve a Console policy change.
    let op_nonce_for_console = issue_operator_step_up_challenge(&operator_app, op_tok).await;
    let create_pc = serde_json::to_vec(&serde_json::json!({
        "title": "Cross-plane check",
        "operations": [{
            "kind": "update_rule_mode",
            "rule_id": "essentials.credential-stores",
            "mode": "off"
        }]
    }))
    .unwrap();
    let (st_pc, pc_created) = send_rest_json(
        &console_app,
        "/v1/policy-changes",
        CONSOLE_TOK,
        "idem-cross-pc-1",
        None,
        &create_pc,
    )
    .await;
    assert_eq!(st_pc, StatusCode::OK);
    let pc_id = pc_created["change"]["id"].as_str().expect("pc id");
    let (st_pc_apply, pc_applied) = send_rest_json(
        &console_app,
        &format!("/v1/policy-changes/{pc_id}:apply"),
        CONSOLE_TOK,
        "idem-cross-pc-apply",
        None,
        b"{}",
    )
    .await;
    assert_eq!(st_pc_apply, StatusCode::OK);
    assert_eq!(pc_applied["change"]["state"], "AWAITING_APPROVAL");
    let approve_path = format!("/v1/policy-changes/{pc_id}:approve");
    let approve_proof = con_key.sign_bytes(
        crate::step_up::STEP_UP_DOMAIN,
        &crate::step_up::proof_payload(
            "con-su",
            &op_nonce_for_console,
            crate::step_up::ProofScope {
                method: "POST",
                path: &approve_path,
                if_match: "",
                body_sha256: &sha256_hex(b"{}"),
            },
        ),
    );
    let (st_cross_approve, _) = send_rest_json(
        &console_app,
        &approve_path,
        con_tok,
        "idem-cross-pc-approve",
        Some((&op_nonce_for_console, &approve_proof)),
        b"{}",
    )
    .await;
    assert_eq!(st_cross_approve, StatusCode::FORBIDDEN);

    // Retention preset widening requires Operator step-up; Rollback that reduces audit_days also requires step-up.
    let (st, pci_staged): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        op_tok,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "standard".into(),
            retention_preset: "pci-dss-4".into(),
            otlp_enabled: false,
            release_channel: "stable".into(),
            summary: "Widen telemetry via pci-dss-4".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pci_id = pci_staged
        .revision
        .into_option()
        .expect("pci rev")
        .revision_id;
    let (st_pci_no_su, _) = post_raw_json(
        &operator_app,
        apply_path,
        Some(op_tok),
        true,
        &ApplyConfigRevisionRequest {
            revision_id: pci_id.clone(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_pci_no_su, StatusCode::FORBIDDEN);
    let pci_nonce = issue_operator_step_up_challenge(&operator_app, op_tok).await;
    assert_eq!(
        post_signed_operator_apply(
            &operator_app,
            op_tok,
            "op-su",
            &pci_nonce,
            &op_key,
            &ApplyConfigRevisionRequest {
                revision_id: pci_id,
                ..Default::default()
            },
        )
        .await,
        StatusCode::OK
    );

    let (st, sox_staged): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        op_tok,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "standard".into(),
            retention_preset: "sox-itgc".into(),
            otlp_enabled: false,
            release_channel: "stable".into(),
            summary: "Extend audit floor to sox-itgc".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let sox_id = sox_staged
        .revision
        .into_option()
        .expect("sox rev")
        .revision_id;
    let sox_nonce = issue_operator_step_up_challenge(&operator_app, op_tok).await;
    assert_eq!(
        post_signed_operator_apply(
            &operator_app,
            op_tok,
            "op-su",
            &sox_nonce,
            &op_key,
            &ApplyConfigRevisionRequest {
                revision_id: sox_id.clone(),
                ..Default::default()
            },
        )
        .await,
        StatusCode::OK
    );

    // Rolling back from sox-itgc reduces audit_days (widening safety change) and requires step-up.
    let (st_rb_no_su, _) = post_raw_json(
        &operator_app,
        rollback_path,
        Some(op_tok),
        true,
        &RollbackConfigRevisionRequest {
            target_revision_id: None,
            reason: "Attempt audit reduction without step-up".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_rb_no_su, StatusCode::FORBIDDEN);

    let rb_console_nonce = issue_operator_step_up_challenge(&console_app, con_tok).await;
    let (st_rb_cross, _) = post_signed_operator_raw(
        &operator_app,
        op_tok,
        "op-su",
        &rb_console_nonce,
        &op_key,
        &SignedOperatorRequest {
            path: rollback_path,
            if_match: None,
            sign_method: "POST",
            sign_path: rollback_path,
            sign_if_match: "",
            sign_body: None,
        },
        &RollbackConfigRevisionRequest {
            target_revision_id: None,
            reason: "Cross-plane probe".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_rb_cross, StatusCode::FORBIDDEN);

    // Rollback to Validated (unapplied) or Applied (current) revision is rejected with INVALID_ARGUMENT (400).
    let (st, unapplied_staged): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        op_tok,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "standard".into(),
            retention_preset: "default".into(),
            otlp_enabled: false,
            release_channel: "stable".into(),
            summary: "Never applied candidate".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let unapplied_id = unapplied_staged
        .revision
        .into_option()
        .expect("unapplied")
        .revision_id;
    for bad_target in [unapplied_id, sox_id] {
        let su = issue_operator_step_up_challenge(&operator_app, op_tok).await;
        let (st_bad_rb, _) = post_signed_operator_raw(
            &operator_app,
            op_tok,
            "op-su",
            &su,
            &op_key,
            &SignedOperatorRequest {
                path: rollback_path,
                if_match: None,
                sign_method: "POST",
                sign_path: rollback_path,
                sign_if_match: "",
                sign_body: None,
            },
            &RollbackConfigRevisionRequest {
                target_revision_id: Some(bad_target),
                reason: "Invalid target state".into(),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(st_bad_rb, StatusCode::BAD_REQUEST);
    }

    let rb_nonce = issue_operator_step_up_challenge(&operator_app, op_tok).await;
    assert_eq!(
        post_signed_operator_raw(
            &operator_app,
            op_tok,
            "op-su",
            &rb_nonce,
            &op_key,
            &SignedOperatorRequest {
                path: rollback_path,
                if_match: None,
                sign_method: "POST",
                sign_path: rollback_path,
                sign_if_match: "",
                sign_body: None,
            },
            &RollbackConfigRevisionRequest {
                target_revision_id: None,
                reason: "Authorized rollback".into(),
                ..Default::default()
            },
        )
        .await
        .0,
        StatusCode::OK
    );

    // RunBackupDrill needs backup.run, which the platform observer lacks; size bounds and
    // sanitized errors hold.
    let (st_drill_denied, _) = post_raw_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
        Some(ro_tok),
        true,
        &RunBackupDrillRequest {
            kind: "backup".into(),
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_drill_denied, StatusCode::FORBIDDEN);
    let (st_drill_con, _) = post_raw_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
        Some(con_tok),
        true,
        &RunBackupDrillRequest {
            kind: "backup".into(),
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_drill_con, StatusCode::UNAUTHORIZED);

    let too_long = "x".repeat(513);
    let (st_long_stage, _) = post_raw_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        Some(op_tok),
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "standard".into(),
            retention_preset: "default".into(),
            otlp_enabled: false,
            release_channel: "stable".into(),
            summary: too_long.clone(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_long_stage, StatusCode::BAD_REQUEST);
    let (st_long_rb, _) = post_raw_json(
        &operator_app,
        rollback_path,
        Some(op_tok),
        true,
        &RollbackConfigRevisionRequest {
            target_revision_id: None,
            reason: too_long.clone(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_long_rb, StatusCode::BAD_REQUEST);
    let (st_long_drill, _) = post_raw_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
        Some(OP_TOK),
        true,
        &RunBackupDrillRequest {
            kind: "backup".into(),
            note: Some(too_long),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_long_drill, StatusCode::BAD_REQUEST);

    let (st_reset_err, reset_body) = post_raw_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ResetTargetBreaker",
        Some(op_tok),
        true,
        &ResetTargetBreakerRequest {
            target_id: "   ".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_reset_err, StatusCode::BAD_REQUEST);
    assert!(!reset_body.contains("KvError"));
    assert!(!reset_body.contains("Serialization"));
}

#[tokio::test]
async fn operator_pruning_audit_chain_and_sqlite_kv_isolation() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-op-sqlite-iso-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let mut state = AppState::init(StorageBackend::Disk(dir.clone()), true).expect("init sqlite");
    let mut limits = (*state.limits).clone();
    let budget = u32::try_from(
        limits
            .server
            .operator
            .max_config_revisions
            .saturating_add(limits.server.operator.max_backup_drills)
            .saturating_mul(2),
    )
    .unwrap_or(u32::MAX);
    limits.server.rpc.critical_per_window = budget;
    limits.server.rpc.bulk_per_window = budget;
    state.limits = std::sync::Arc::new(limits);
    let sec = test_security();
    let console_app = routes::build_console_router_with_security(state.clone(), None, sec.clone());
    let operator_app =
        routes::build_operator_router_with_security(state.clone(), None, sec.clone());

    let (st, s1): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        OP_TOK,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "standard".into(),
            retention_preset: "default".into(),
            otlp_enabled: false,
            release_channel: "stable".into(),
            summary: "Applied rev 1".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rev1_id = s1.revision.into_option().expect("rev1").revision_id;
    let (st, _): (_, ApplyConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        OP_STEPUP_TOK,
        true,
        &ApplyConfigRevisionRequest {
            revision_id: rev1_id.clone(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, s2): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        OP_TOK,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "works-council".into(),
            retention_preset: "default".into(),
            otlp_enabled: false,
            release_channel: "stable".into(),
            summary: "Applied rev 2".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rev2_id = s2.revision.into_option().expect("rev2").revision_id;
    let (st, _): (_, ApplyConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision",
        OP_STEPUP_TOK,
        true,
        &ApplyConfigRevisionRequest {
            revision_id: rev2_id.clone(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    for i in 0..35_usize {
        let (st, _): (_, StageConfigRevisionResponse) = post_json(
            &operator_app,
            "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
            OP_TOK,
            true,
            &StageConfigRevisionRequest {
                capture_level: "metadata-only".into(),
                privacy_profile: "works-council".into(),
                retention_preset: "default".into(),
                otlp_enabled: false,
                release_channel: "stable".into(),
                summary: format!("Pruned stage {i}"),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    for i in 0..70_usize {
        let (st, _): (_, RunBackupDrillResponse) = post_json(
            &operator_app,
            "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
            OP_TOK,
            true,
            &RunBackupDrillRequest {
                kind: "backup".into(),
                note: Some(format!("Pruned drill {i}")),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    let (st, op_state): (_, GetOperatorStateResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/GetOperatorState",
        OP_TOK,
        false,
        &GetOperatorStateRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        op_state.revisions.len(),
        state.limits.server.operator.max_config_revisions
    );
    assert!(op_state.revisions.iter().any(|r| r.revision_id == rev2_id));
    assert!(op_state.revisions.iter().any(|r| r.revision_id == rev1_id));
    assert_eq!(
        op_state.drills.len(),
        state.limits.server.operator.max_backup_drills
    );

    // Exceed max_audit_entries so entries move to the archive and the whole history verifies.
    let recorded_before = state
        .operator_audit_entries()
        .expect("verified ledger")
        .len();
    for i in 0..420_usize {
        let (st, _): (_, StageConfigRevisionResponse) = post_json(
            &operator_app,
            "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
            OP_TOK,
            true,
            &StageConfigRevisionRequest {
                capture_level: "metadata-only".into(),
                privacy_profile: "works-council".into(),
                retention_preset: "default".into(),
                otlp_enabled: false,
                release_channel: "stable".into(),
                summary: format!("Audit rotation {i}"),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    let rotated = state
        .operator_audit_entries()
        .expect("archived ledger still verifies");
    assert_eq!(
        rotated.len(),
        recorded_before + 420,
        "no operator audit entry is dropped"
    );
    assert!(rotated.len() > state.limits.server.operator.max_audit_entries);

    // Drive operator GitOps binding, operator step-up challenge, and console state on disk.
    let bind_src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &format!("Bearer {OP_STEPUP_TOK}")),
        ("content-type", "application/json"),
    ]);
    let bind_confirm = crate::confirm::test_support::preview_confirm_headers(
        &operator_app,
        axum::http::Method::PUT,
        "/v1/gitops-binding",
        &bind_src,
        br#"{"source":"none"}"#,
    )
    .await;
    let mut bind_req = Request::put("/v1/gitops-binding")
        .header(header::AUTHORIZATION, format!("Bearer {OP_STEPUP_TOK}"))
        .header("idempotency-key", "idem-sqlite-bind")
        .header(header::CONTENT_TYPE, "application/json");
    for (k, v) in bind_confirm {
        bind_req = bind_req.header(k, v);
    }
    let bind_resp = operator_app
        .clone()
        .oneshot(bind_req.body(Body::from(r#"{"source":"none"}"#)).unwrap())
        .await
        .unwrap();
    assert_eq!(bind_resp.status(), StatusCode::OK);

    let (st, _): (_, CreateLegalHoldResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/CreateLegalHold",
        ALICE_TOK,
        true,
        &CreateLegalHoldRequest {
            matter_ref: "MATTER-SQLITE-ISO".into(),
            reason: "SQLite isolation test".into(),
            pseudonym_or_session: "prn_iso_01".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let conn = rusqlite::Connection::open_with_flags(
        dir.join("relational.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("open relational.sqlite3");
    let mut stmt = conn
        .prepare("SELECT DISTINCT namespace FROM operator_kv ORDER BY namespace")
        .unwrap();
    let op_namespaces: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert!(op_namespaces.iter().any(|n| n == "operator.governance"));
    assert!(op_namespaces.iter().any(|n| n == "operator.audit"));
    assert!(op_namespaces.iter().any(|n| n == "gitops.binding"));

    let leaked_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM tenant_kv WHERE namespace LIKE 'operator.%' OR namespace LIKE 'bff.operator.%' OR namespace IN ('gitops.binding', 'gitops.operations')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(leaked_count, 0);

    drop(stmt);
    drop(conn);

    // The embedded store admits one server per directory, so a second instance sees operator
    // state only through what the first persisted: reopen the directory and check its ETags.
    let (st_a1, state_a1): (_, GetOperatorStateResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/GetOperatorState",
        OP_TOK,
        false,
        &GetOperatorStateRequest::default(),
    )
    .await;
    assert_eq!(st_a1, StatusCode::OK);
    let etag_a1 = state_a1.revision.into_option().expect("etag_a1").etag;

    let (st_stage_a, _): (_, StageConfigRevisionResponse) = post_json(
        &operator_app,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        OP_TOK,
        true,
        &StageConfigRevisionRequest {
            capture_level: "metadata-only".into(),
            privacy_profile: "standard".into(),
            retention_preset: "default".into(),
            otlp_enabled: false,
            release_channel: "canary".into(),
            summary: "Restart propagation check".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_stage_a, StatusCode::OK);

    let in_use = AppState::init(StorageBackend::Disk(dir.clone()), false)
        .err()
        .expect("a second server on the same directory is refused");
    assert_eq!(in_use.code, grdr_server_config::dir_lock::CODE_DIR_IN_USE);
    drop(console_app);
    drop(operator_app);
    drop(state);

    let replica_b =
        AppState::init(StorageBackend::Disk(dir.clone()), false).expect("init replica_b");
    let operator_b =
        routes::build_operator_router_with_security(replica_b.clone(), None, sec.clone());
    let (st_b2, state_b2): (_, GetOperatorStateResponse) = post_json(
        &operator_b,
        "/grdr.operator.v1alpha1.OperatorService/GetOperatorState",
        OP_TOK,
        false,
        &GetOperatorStateRequest::default(),
    )
    .await;
    assert_eq!(st_b2, StatusCode::OK);
    let etag_b2 = state_b2.revision.into_option().expect("etag_b2").etag;
    assert_ne!(etag_b2, etag_a1);
    assert!(
        state_b2
            .revisions
            .iter()
            .any(|r| r.summary == "Restart propagation check")
    );

    let stage_req_bytes = serde_json::to_vec(&StageConfigRevisionRequest {
        capture_level: "metadata-only".into(),
        privacy_profile: "standard".into(),
        retention_preset: "default".into(),
        otlp_enabled: false,
        release_channel: "stable".into(),
        summary: "Stale replica ETag".into(),
        ..Default::default()
    })
    .unwrap();
    let op_src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &format!("Bearer {OP_TOK}")),
        ("content-type", "application/json"),
        ("connect-protocol-version", "1"),
    ]);
    let stage_confirm = crate::confirm::test_support::preview_confirm_headers(
        &operator_b,
        axum::http::Method::POST,
        "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
        &op_src,
        &stage_req_bytes,
    )
    .await;
    let mut stage_b = Request::post("/grdr.operator.v1alpha1.OperatorService/StageConfigRevision")
        .header(header::AUTHORIZATION, format!("Bearer {OP_TOK}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1")
        .header(header::IF_MATCH, etag_a1.as_str());
    for (k, v) in stage_confirm {
        stage_b = stage_b.header(k, v);
    }
    let stage_stale_on_b = operator_b
        .clone()
        .oneshot(stage_b.body(Body::from(stage_req_bytes)).unwrap())
        .await
        .unwrap();
    assert!(matches!(
        stage_stale_on_b.status(),
        StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED
    ));

    let drill_req_bytes = serde_json::to_vec(&RunBackupDrillRequest {
        kind: "backup".into(),
        note: Some("HA replica drill".into()),
        ..Default::default()
    })
    .unwrap();
    let drill_confirm = crate::confirm::test_support::preview_confirm_headers(
        &operator_b,
        axum::http::Method::POST,
        "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
        &op_src,
        &drill_req_bytes,
    )
    .await;
    let mut drill_b = Request::post("/grdr.operator.v1alpha1.OperatorService/RunBackupDrill")
        .header(header::AUTHORIZATION, format!("Bearer {OP_TOK}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1")
        .header(header::IF_MATCH, etag_b2.as_str());
    for (k, v) in drill_confirm {
        drill_b = drill_b.header(k, v);
    }
    let drill_fresh_on_b = operator_b
        .clone()
        .oneshot(drill_b.body(Body::from(drill_req_bytes)).unwrap())
        .await
        .unwrap();
    assert_eq!(drill_fresh_on_b.status(), StatusCode::OK);

    drop(operator_b);
    drop(replica_b);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn surfaces_review_promotion_enforces_author_separation_and_auth() {
    use grdr_model::{ActionClass, AuditEntry, DecideInput, Mode};
    use grdr_proto::api::policy::{
        CreateRuleRequest, CreateRuleResponse, UpdateRuleModeRequest, UpdateRuleModeResponse,
        UpdateRuleRequest, UpdateRuleResponse,
    };
    use grdr_proto::common::{ActionClass as ProtoActionClass, Mode as ProtoMode, RuleMatch};

    const TECH_A_TOK: &str = "tech-a-secret";
    const TECH_B_TOK: &str = "tech-b-secret";
    const AUTHOR_ONLY_TOK: &str = "author-only-secret";
    const CUSTOM_A_TOK: &str = "custom-a-secret";
    const CUSTOM_B_TOK: &str = "custom-b-secret";

    let state = AppState::init(StorageBackend::Memory, true).expect("init");
    let owner_ctx = crate::auth::AuthContext {
        principal_id: "acc_owner".into(),
        tenant_id: "org-default".into(),
        plane: AuthPlane::Console,
        kind: crate::auth::PrincipalKind::Person,
        roles: vec!["owner".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: crate::auth::ConfirmAssertion::StepUpVerified,
    };
    crate::access::custom_roles::create(
        &state,
        &owner_ctx,
        16,
        crate::access::custom_roles::RoleDraft {
            id: "custom-review".into(),
            name: "Custom Review Role".into(),
            summary: "Can draft rules and approve policy changes".into(),
            permissions: vec![
                "policy.read".into(),
                "policy.draft.write".into(),
                "policy.change.approve".into(),
            ],
        },
    )
    .await
    .expect("create custom review role");

    let mut sec = test_security();
    for (tok, id, role) in [
        (
            TECH_A_TOK,
            "tech-a@acme.example",
            "provider-policy-technician",
        ),
        (
            TECH_B_TOK,
            "tech-b@acme.example",
            "provider-policy-technician",
        ),
        (AUTHOR_ONLY_TOK, "author-only@acme.example", "policy-author"),
        (CUSTOM_A_TOK, "custom-a@acme.example", "custom-review"),
        (CUSTOM_B_TOK, "custom-b@acme.example", "custom-review"),
    ] {
        sec.principal_tokens.insert(
            tok.to_owned(),
            PrincipalIdentity {
                principal_id: id.to_owned(),
                tenant_id: "org-default".to_owned(),
                plane: AuthPlane::Console,
                kind: crate::auth::PrincipalKind::Person,
                roles: vec![role.to_owned()],
                assurance: crate::auth::ConfirmAssertion::None,
            },
        );
    }

    let console_app = routes::build_console_router_with_security(state.clone(), None, sec);
    let (pack_id, device_id) = {
        let guard = state.inner.read().await;
        (
            guard.packs_for("org-default")[0].id.clone(),
            guard.devices[0].id.clone(),
        )
    };

    let create_watch_rule = |tok: &str, marker: &str, mode: ProtoMode| {
        let app = console_app.clone();
        let pack_id = pack_id.clone();
        let tok = tok.to_owned();
        let marker = marker.to_owned();
        async move {
            let (st, resp): (StatusCode, CreateRuleResponse) = post_json(
                &app,
                "/grdr.api.policy.v1alpha1.PolicyService/CreateRule",
                &tok,
                true,
                &CreateRuleRequest {
                    pack_id: Some(pack_id),
                    title: format!("Review auth test {marker}"),
                    description: format!("Matches {marker}"),
                    mode: mode.into(),
                    min_grade: None,
                    matcher: Some(RuleMatch {
                        action_classes: vec![ProtoActionClass::FileRead.into()],
                        target_prefixes: vec![],
                        target_contains: vec![marker],
                        agents: vec![],
                        ..Default::default()
                    })
                    .into(),
                    reason_template: "Review queue promotion test".into(),
                    cedar: None,
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            resp.rule.into_option().expect("created rule").id
        }
    };

    let trigger_watch_cluster = |marker: &str, rule_id: &str| {
        let state = state.clone();
        let app = console_app.clone();
        let device_id = device_id.clone();
        let marker = marker.to_owned();
        let rule_id = rule_id.to_owned();
        async move {
            state
                .evaluate_and_record(DecideInput {
                    session_id: Some(format!("sess-{marker}")),
                    device_id: Some(device_id),
                    device_name: None,
                    agent_name: "claude-code".into(),
                    action_class: ActionClass::FileRead,
                    control_point: None,
                    target: format!("/workspace/notes/{marker}.txt"),
                    summary: None,
                })
                .await
                .expect("evaluate watch rule");
            let (st_q, queue): (_, ListReviewQueueResponse) = post_json(
                &app,
                "/grdr.api.surfaces.v1alpha1.SurfaceService/ListReviewQueue",
                CONSOLE_TOK,
                false,
                &ListReviewQueueRequest::default(),
            )
            .await;
            assert_eq!(st_q, StatusCode::OK);
            queue
                .clusters
                .into_iter()
                .find(|c| c.rule_id == rule_id)
                .expect("cluster for watch rule")
                .id
        }
    };

    // 1. Built-in `provider-policy-technician` cannot self-promote a rule it created, even with a spoofed actor.
    let rule_tech = create_watch_rule(TECH_A_TOK, "review-marker-tech-a", ProtoMode::Watch).await;
    let cluster_tech = trigger_watch_cluster("review-marker-tech-a", &rule_tech).await;

    let (st_self, err_self) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        Some(TECH_A_TOK),
        true,
        &DecideReviewClusterRequest {
            id: cluster_tech.clone(),
            decision: "promote".into(),
            target_mode: Some("ask".into()),
            note: None,
            actor: Some("someone-else@acme.example".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_self, StatusCode::FORBIDDEN);
    assert!(
        err_self.contains("PROPOSER_SELF_APPROVAL_FORBIDDEN"),
        "expected self-approval refusal, got {err_self}"
    );

    // Caller without `policy.change.approve` cannot promote out of Watch.
    let (st_no_perm, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        Some(AUTHOR_ONLY_TOK),
        true,
        &DecideReviewClusterRequest {
            id: cluster_tech.clone(),
            decision: "promote".into(),
            target_mode: Some("ask".into()),
            note: None,
            actor: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_no_perm, StatusCode::FORBIDDEN);

    // Distinct `provider-policy-technician` can promote the rule to Ask.
    let (st_ok, promoted_tech): (_, DecideReviewClusterResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        TECH_B_TOK,
        true,
        &DecideReviewClusterRequest {
            id: cluster_tech,
            decision: "promote".into(),
            target_mode: Some("ask".into()),
            note: Some("Peer verified".into()),
            actor: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(
        promoted_tech
            .cluster
            .into_option()
            .expect("decided cluster")
            .status,
        grdr_proto::common::ReviewClusterStatus::Promoted
    );
    {
        let guard = state.inner.read().await;
        let rule = guard
            .packs_for("org-default")
            .iter()
            .flat_map(|p| p.rules.iter())
            .find(|r| r.id == rule_tech)
            .expect("rule_tech");
        assert_eq!(rule.mode, Mode::Ask);
    }

    // 2. Custom-role `UpdateRule` updates rule author from `auth.principal_id` (ignoring client `actor`).
    let rule_upd = create_watch_rule(CUSTOM_A_TOK, "review-marker-upd", ProtoMode::Watch).await;
    let (st_upd, _): (StatusCode, UpdateRuleResponse) = post_json(
        &console_app,
        "/grdr.api.policy.v1alpha1.PolicyService/UpdateRule",
        CUSTOM_B_TOK,
        true,
        &UpdateRuleRequest {
            id: rule_upd.clone(),
            title: Some("Updated watch rule".into()),
            description: None,
            mode: None,
            min_grade: None,
            matcher: None.into(),
            reason_template: None,
            cedar: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_upd, StatusCode::OK);
    let cluster_upd = trigger_watch_cluster("review-marker-upd", &rule_upd).await;
    let (st_upd_self, err_upd_self) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        Some(CUSTOM_B_TOK),
        true,
        &DecideReviewClusterRequest {
            id: cluster_upd.clone(),
            decision: "promote".into(),
            target_mode: Some("ask".into()),
            note: None,
            actor: Some("other@acme.example".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_upd_self, StatusCode::FORBIDDEN);
    assert!(
        err_upd_self.contains("PROPOSER_SELF_APPROVAL_FORBIDDEN"),
        "expected UpdateRule modifier self-approval refusal, got {err_upd_self}"
    );
    let (st_upd_peer, _) = post_json::<_, DecideReviewClusterResponse>(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        CUSTOM_A_TOK,
        true,
        &DecideReviewClusterRequest {
            id: cluster_upd,
            decision: "promote".into(),
            target_mode: Some("ask".into()),
            note: None,
            actor: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_upd_peer, StatusCode::OK);

    // 3. `UpdateRuleMode` (`Off -> Watch`) attributes authorship and survives >500 audit events.
    let rule_mode = create_watch_rule(CUSTOM_A_TOK, "review-marker-mode", ProtoMode::Off).await;
    let (st_mode, _): (StatusCode, UpdateRuleModeResponse) = post_json(
        &console_app,
        "/grdr.api.policy.v1alpha1.PolicyService/UpdateRuleMode",
        CUSTOM_B_TOK,
        true,
        &UpdateRuleModeRequest {
            id: rule_mode.clone(),
            mode: ProtoMode::Watch.into(),
            replay_confirmed: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_mode, StatusCode::OK);
    let cluster_mode = trigger_watch_cluster("review-marker-mode", &rule_mode).await;
    {
        let mut guard = state.inner.write().await;
        guard.audit.retain(|e| e.target != rule_mode);
        let now = jiff::Timestamp::now();
        for idx in 0..510 {
            guard.audit.push(AuditEntry {
                id: format!("aud-noise-{idx}"),
                timestamp: now,
                kind: "decision.recorded".into(),
                actor: "sensor".into(),
                summary: "noise".into(),
                target: "unrelated".into(),
                org_id: None,
                policy_change: None,
            });
        }
    }
    let (st_mode_self, err_mode_self) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        Some(CUSTOM_B_TOK),
        true,
        &DecideReviewClusterRequest {
            id: cluster_mode.clone(),
            decision: "promote".into(),
            target_mode: Some("block".into()),
            note: None,
            actor: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_mode_self, StatusCode::FORBIDDEN);
    assert!(
        err_mode_self.contains("PROPOSER_SELF_APPROVAL_FORBIDDEN"),
        "expected UpdateRuleMode author refusal after audit eviction, got {err_mode_self}"
    );
    let (st_mode_peer, _) = post_json::<_, DecideReviewClusterResponse>(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        CUSTOM_A_TOK,
        true,
        &DecideReviewClusterRequest {
            id: cluster_mode,
            decision: "promote".into(),
            target_mode: Some("block".into()),
            note: None,
            actor: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_mode_peer, StatusCode::OK);
    {
        let guard = state.inner.read().await;
        let rule = guard
            .packs_for("org-default")
            .iter()
            .flat_map(|p| p.rules.iter())
            .find(|r| r.id == rule_mode)
            .expect("rule_mode");
        assert_eq!(rule.mode, Mode::Block);
    }

    // 4. Legacy `"review.promote"` audit fallback still blocks that actor when `rule_authors` is absent.
    let rule_legacy =
        create_watch_rule(TECH_A_TOK, "review-marker-legacy-promo", ProtoMode::Watch).await;
    let cluster_legacy = trigger_watch_cluster("review-marker-legacy-promo", &rule_legacy).await;
    {
        let mut guard = state.inner.write().await;
        guard.rule_authors.remove(&rule_legacy);
        guard.audit.retain(|e| e.target != rule_legacy);
        guard.audit.push(AuditEntry {
            id: "aud-legacy-promo".into(),
            timestamp: jiff::Timestamp::now(),
            kind: "review.promote".into(),
            actor: "tech-a@acme.example".into(),
            summary: "Legacy promotion".into(),
            target: rule_legacy.clone(),
            org_id: None,
            policy_change: None,
        });
    }
    let (st_leg_self, err_leg_self) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        Some(TECH_A_TOK),
        true,
        &DecideReviewClusterRequest {
            id: cluster_legacy.clone(),
            decision: "promote".into(),
            target_mode: Some("ask".into()),
            note: None,
            actor: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_leg_self, StatusCode::FORBIDDEN);
    assert!(
        err_leg_self.contains("PROPOSER_SELF_APPROVAL_FORBIDDEN"),
        "expected legacy review.promote self-approval refusal, got {err_leg_self}"
    );
    let (st_leg_peer, _) = post_json::<_, DecideReviewClusterResponse>(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        TECH_B_TOK,
        true,
        &DecideReviewClusterRequest {
            id: cluster_legacy,
            decision: "promote".into(),
            target_mode: Some("ask".into()),
            note: None,
            actor: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_leg_peer, StatusCode::OK);

    // 5. Non-baseline rule without recorded author metadata cannot be promoted out of Watch.
    let rule_unknown =
        create_watch_rule(TECH_A_TOK, "review-marker-unknown-author", ProtoMode::Watch).await;
    let cluster_unknown =
        trigger_watch_cluster("review-marker-unknown-author", &rule_unknown).await;
    {
        let mut guard = state.inner.write().await;
        guard.rule_authors.remove(&rule_unknown);
        guard.audit.retain(|e| e.target != rule_unknown);
    }
    let (st_unknown, err_unknown) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/DecideReviewCluster",
        Some(TECH_B_TOK),
        true,
        &DecideReviewClusterRequest {
            id: cluster_unknown,
            decision: "promote".into(),
            target_mode: Some("ask".into()),
            note: None,
            actor: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_unknown, StatusCode::FORBIDDEN);
    assert!(
        err_unknown.contains("requires recorded rule authorship"),
        "expected unknown-author refusal, got {err_unknown}"
    );
}

#[tokio::test]
async fn browser_policies_and_verdicts_are_partitioned_per_org() {
    use grdr_proto::api::policy::{
        ListBrowserPoliciesRequest, ListBrowserPoliciesResponse, UpdateBrowserPolicyRequest,
        UpdateBrowserPolicyResponse,
    };
    use grdr_proto::api::verdict::{EvaluateBrowserRequest, EvaluateBrowserResponse};
    use grdr_proto::common::{BrowserDlpClass, Mode, Verdict};

    let mut state = AppState::init(StorageBackend::Memory, true).expect("init store");
    state.ephemeral_outbox = true;
    let sec = test_security();
    let console_app = routes::build_console_router_with_security(state.clone(), None, sec);

    let (st_a0, list_a0): (_, ListBrowserPoliciesResponse) = post_json(
        &console_app,
        "/grdr.api.policy.v1alpha1.PolicyService/ListBrowserPolicies",
        ALICE_TOK,
        false,
        &ListBrowserPoliciesRequest::default(),
    )
    .await;
    assert_eq!(st_a0, StatusCode::OK);
    let first = list_a0
        .policies
        .first()
        .expect("seeded browser policy")
        .clone();
    let domain = first.domains.first().expect("policy domain").clone();
    let orig_mode_b = first.mode;
    let orig_uploads_b = first.block_file_uploads;
    let orig_blocked_b = first.blocked_24h;

    // Org A locks down the browser app to Block via Connect RPC.
    let (st_upd_a, upd_a): (_, UpdateBrowserPolicyResponse) = post_json(
        &console_app,
        "/grdr.api.policy.v1alpha1.PolicyService/UpdateBrowserPolicy",
        ALICE_TOK,
        true,
        &UpdateBrowserPolicyRequest {
            id: first.id.clone(),
            mode: Some(Mode::Block.into()),
            block_file_uploads: Some(true),
            block_secret_paste: Some(true),
            managed_extension_only: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_upd_a, StatusCode::OK);
    assert_eq!(upd_a.policy.as_option().unwrap().mode, Mode::Block);

    // Org B's view over both Connect RPC and REST remains untouched.
    let (st_b0, list_b0): (_, ListBrowserPoliciesResponse) = post_json(
        &console_app,
        "/grdr.api.policy.v1alpha1.PolicyService/ListBrowserPolicies",
        TENANT_B_TOK,
        false,
        &ListBrowserPoliciesRequest::default(),
    )
    .await;
    assert_eq!(st_b0, StatusCode::OK);
    let policy_b0 = list_b0
        .policies
        .iter()
        .find(|p| p.id == first.id)
        .expect("tenant b policy");
    assert_eq!(policy_b0.mode, orig_mode_b);
    assert_eq!(policy_b0.block_file_uploads, orig_uploads_b);

    // Org B updates the same policy ID via REST PUT to Watch without uploads blocking.
    let put_b_path = format!("/v1/browser-policies/{}", first.id);
    let put_b_auth = format!("Bearer {TENANT_B_TOK}");
    let put_b_body = serde_json::to_vec(&serde_json::json!({
        "mode": "watch",
        "blockFileUploads": false,
        "blockSecretPaste": false,
        "managedExtensionOnly": false
    }))
    .unwrap();
    let put_b_src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &put_b_auth),
        ("content-type", "application/json"),
    ]);
    let put_b_confirm = crate::confirm::test_support::preview_confirm_headers(
        &console_app,
        axum::http::Method::PUT,
        &put_b_path,
        &put_b_src,
        &put_b_body,
    )
    .await;
    let mut put_b_builder = Request::put(&put_b_path)
        .header(header::AUTHORIZATION, &put_b_auth)
        .header("idempotency-key", "idem-bp-tenant-b-watch")
        .header(header::CONTENT_TYPE, "application/json");
    for (k, v) in put_b_confirm {
        put_b_builder = put_b_builder.header(k, v);
    }
    let put_b_resp = console_app
        .clone()
        .oneshot(put_b_builder.body(Body::from(put_b_body)).unwrap())
        .await
        .unwrap();
    assert_eq!(put_b_resp.status(), StatusCode::OK);

    // Org A still retains Block via Connect RPC and REST GET while Org B sees Watch.
    let get_a_rest = console_app
        .clone()
        .oneshot(
            Request::get("/v1/browser-policies")
                .header(header::AUTHORIZATION, format!("Bearer {ALICE_TOK}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_a_rest.status(), StatusCode::OK);
    let rest_a_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(get_a_rest.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let rest_a_policy = rest_a_json["policies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == first.id)
        .unwrap();
    assert_eq!(
        rest_a_policy["blockFileUploads"],
        serde_json::Value::Bool(true)
    );

    let get_b_rest = console_app
        .clone()
        .oneshot(
            Request::get("/v1/browser-policies")
                .header(header::AUTHORIZATION, format!("Bearer {TENANT_B_TOK}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_b_rest.status(), StatusCode::OK);
    let rest_b_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(get_b_rest.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let rest_b_policy = rest_b_json["policies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == first.id)
        .unwrap();
    assert!(!rest_b_policy["blockFileUploads"].as_bool().unwrap_or(false));

    // EvaluateBrowser uses caller tenant policy and only increments caller audit/counters.
    let eval_req = EvaluateBrowserRequest {
        app_id: first.id.clone(),
        domain,
        dlp_class: BrowserDlpClass::FileUpload.into(),
        file_extension: Some("txt".into()),
        has_secret_match: true,
        ..Default::default()
    };
    let (st_eval_a, eval_a): (_, EvaluateBrowserResponse) = post_json(
        &console_app,
        "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateBrowser",
        ALICE_TOK,
        false,
        &eval_req,
    )
    .await;
    assert_eq!(st_eval_a, StatusCode::OK);
    assert_eq!(eval_a.verdict, Verdict::Deny);

    let (st_eval_b, eval_b): (_, EvaluateBrowserResponse) = post_json(
        &console_app,
        "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateBrowser",
        TENANT_B_TOK,
        false,
        &eval_req,
    )
    .await;
    assert_eq!(st_eval_b, StatusCode::OK);
    assert_ne!(eval_b.verdict, Verdict::Deny);

    let guard = state.inner.read().await;
    let policies_a = guard.browser_policies_for("org-default");
    let policies_b = guard.browser_policies_for("org-tenant-b");
    let a_entry = policies_a.iter().find(|p| p.id == first.id).unwrap();
    let b_entry = policies_b.iter().find(|p| p.id == first.id).unwrap();
    assert_eq!(a_entry.mode, grdr_model::Mode::Block);
    assert_eq!(b_entry.mode, grdr_model::Mode::Watch);
    assert_eq!(a_entry.blocked_24h, orig_blocked_b + 1);
    assert_eq!(b_entry.blocked_24h, orig_blocked_b);
}

#[tokio::test]
async fn surface_service_compliance_first_run_holds_reid_exports_and_provider_are_isolated_per_org()
{
    use grdr_model::{
        ActionAttempt, ActionClass, ControlPoint, Device, Finding, FindingClass, FindingLifecycle,
        FindingSeverity, InstallProfile, ProvenanceSource, SpanKind,
    };
    use grdr_proto::api::surfaces::UpdateCompliancePolicyResponse;

    const DPO_A2_TOK: &str = "dpo-a2-stepup-tok";
    const REP_A_TOK: &str = "rep-a-stepup-tok";
    const DPO_B_TOK: &str = "dpo-b-stepup-tok";
    const DPO_B2_TOK: &str = "dpo-b2-stepup-tok";
    const REP_B_TOK: &str = "rep-b-stepup-tok";
    const SHARED_A_TOK: &str = "shared-principal-org-a-tok";
    const SHARED_B_TOK: &str = "shared-principal-org-b-tok";

    let mut sec = test_security();
    for (tok, id, tenant_id, assurance) in [
        (
            DPO_A2_TOK,
            "dpo-a2@acme.example",
            "org-default",
            ConfirmAssertion::StepUpVerified,
        ),
        (
            REP_A_TOK,
            "rep-a@acme.example",
            "org-default",
            ConfirmAssertion::StepUpVerified,
        ),
        (
            DPO_B_TOK,
            "dpo-b@beta.example",
            "org-tenant-b",
            ConfirmAssertion::StepUpVerified,
        ),
        (
            DPO_B2_TOK,
            "dpo-b2@beta.example",
            "org-tenant-b",
            ConfirmAssertion::StepUpVerified,
        ),
        (
            REP_B_TOK,
            "rep-b@beta.example",
            "org-tenant-b",
            ConfirmAssertion::StepUpVerified,
        ),
        (
            SHARED_A_TOK,
            "shared-admin@acme.example",
            "org-default",
            ConfirmAssertion::ConfirmedIntent,
        ),
        (
            SHARED_B_TOK,
            "shared-admin@acme.example",
            "org-tenant-b",
            ConfirmAssertion::ConfirmedIntent,
        ),
    ] {
        sec.principal_tokens.insert(
            tok.to_owned(),
            PrincipalIdentity {
                principal_id: id.to_owned(),
                tenant_id: tenant_id.to_owned(),
                plane: AuthPlane::Console,
                kind: crate::auth::PrincipalKind::ServiceAccount,
                roles: crate::access::builtin_roles_without_response(),
                assurance,
            },
        );
    }

    let mut state = AppState::init(StorageBackend::Memory, false).expect("init store");
    state.ephemeral_outbox = true;
    let now = jiff::Timestamp::now();
    {
        let mut g = state.inner.write().await;
        crate::store::surfaces_comply_seed::ensure_compliance_seeded_for(
            &mut g,
            "org-default",
            now,
        );
        crate::store::surfaces_comply_seed::ensure_compliance_seeded_for(
            &mut g,
            "org-tenant-b",
            now,
        );
        g.compliance_mut("org-default")
            .unwrap()
            .co_approver_group
            .push("rep-a@acme.example".into());
        g.compliance_mut("org-tenant-b")
            .unwrap()
            .co_approver_group
            .push("rep-b@beta.example".into());

        g.respond
            .register_tenant_binding("org-default", Some("sess-alpha-iso"), Some("dev-alpha-iso"))
            .unwrap();
        g.respond
            .register_tenant_binding("org-tenant-b", Some("sess-beta-iso"), Some("dev-beta-iso"))
            .unwrap();

        for (uid, name, email, pseudonym, dev_id, host) in [
            (
                "usr-alpha-iso",
                "Alpha Iso",
                "alpha-iso@acme.example",
                "prn_alpha_iso",
                "dev-alpha-iso",
                "alpha-host",
            ),
            (
                "usr-beta-iso",
                "Beta Iso",
                "beta-iso@beta.example",
                "prn_beta_iso",
                "dev-beta-iso",
                "beta-host",
            ),
        ] {
            g.user_directory
                .push(crate::store::users::DirectoryUserRecord {
                    id: uid.into(),
                    display_name: name.into(),
                    email: email.into(),
                    department: "Security".into(),
                    idp_source: "scim".into(),
                    pseudonym_id: pseudonym.into(),
                });
            g.devices.push(Device {
                id: dev_id.into(),
                hostname: host.into(),
                os: "macOS".into(),
                arch: "arm64".into(),
                install_profile: InstallProfile::User,
                daemon_version: "0.1.0".into(),
                online: true,
                hook_effective: true,
                agents: vec![],
                mcp_servers: vec![],
                artifacts: vec![],
                user_id: Some(uid.into()),
                user_display: Some(name.into()),
                last_seen: now,
                public_key: None,
                last_refusal: None,
            });
        }
        g.attempts.push(ActionAttempt {
            id: "att-alpha-iso".into(),
            session_id: "sess-alpha-iso".into(),
            device_id: "dev-alpha-iso".into(),
            device_name: "alpha-host".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "env".into(),
            summary: "Alpha attempt".into(),
            timestamp: now,
            user_id: Some("usr-alpha-iso".into()),
            user_display: Some("Alpha Iso".into()),
            turn_index: 1,
            span_id: None,
            parent_span_id: None,
            span_kind: SpanKind::ExecuteTool,
            duration_ms: 5,
            provenance: ProvenanceSource::Mediated,
            secondary_actions: vec![],
            skill_used: None,
            compaction: false,
            ..Default::default()
        });
        g.findings.push(Finding {
            id: "fnd-alpha-iso".into(),
            session_id: "sess-alpha-iso".into(),
            device_id: "dev-alpha-iso".into(),
            device_name: "alpha-host".into(),
            agent_name: "claude-code".into(),
            class: FindingClass::Threat,
            finding_class_other: None,
            severity: FindingSeverity::High,
            lifecycle: FindingLifecycle::Open,
            rule_id: None,
            title: "Alpha finding".into(),
            summary: "Alpha finding summary".into(),
            target: "env".into(),
            detected_at: now,
        });
    }

    let console_app = routes::build_console_router_with_security(state.clone(), None, sec);

    // 1. UpdateCompliancePolicy + pending_profile_downgrade non-collision across orgs.
    let (st, upd_wc_a): (_, UpdateCompliancePolicyResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
        DPO_STEPUP_TOK,
        true,
        &UpdateCompliancePolicyRequest {
            privacy_profile: "works-council".into(),
            presets: vec!["default".into()],
            override_legal_basis: None,
            capture_level: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        upd_wc_a.retention.into_option().unwrap().privacy_profile,
        "works-council"
    );

    let (st, ws_b_init): (_, GetComplianceWorkspaceResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetComplianceWorkspace",
        TENANT_B_TOK,
        false,
        &GetComplianceWorkspaceRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        ws_b_init.retention.into_option().unwrap().privacy_profile,
        "standard"
    );

    let (st, _): (_, UpdateCompliancePolicyResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
        DPO_B_TOK,
        true,
        &UpdateCompliancePolicyRequest {
            privacy_profile: "works-council".into(),
            presets: vec!["default".into()],
            override_legal_basis: None,
            capture_level: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Org A DPO stages downgrade; Org B co-approver cannot complete Org A's pending downgrade.
    let (st, a_staged): (_, UpdateCompliancePolicyResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
        DPO_STEPUP_TOK,
        true,
        &UpdateCompliancePolicyRequest {
            privacy_profile: "standard".into(),
            presets: vec!["default".into()],
            override_legal_basis: Some("Legal basis A".into()),
            capture_level: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        a_staged.retention.into_option().unwrap().privacy_profile,
        "works-council"
    );

    let (st, b_only_stages): (_, UpdateCompliancePolicyResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
        REP_B_TOK,
        true,
        &UpdateCompliancePolicyRequest {
            privacy_profile: "standard".into(),
            presets: vec!["default".into()],
            override_legal_basis: Some("Legal basis B".into()),
            capture_level: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        b_only_stages
            .retention
            .into_option()
            .unwrap()
            .privacy_profile,
        "works-council"
    );

    let (st, a_two_of_three): (_, UpdateCompliancePolicyResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
        DPO_A2_TOK,
        true,
        &UpdateCompliancePolicyRequest {
            privacy_profile: "standard".into(),
            presets: vec!["default".into()],
            override_legal_basis: Some("Legal basis A".into()),
            capture_level: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        a_two_of_three.retention.unwrap().privacy_profile,
        "works-council"
    );

    let (st, a_completed): (_, UpdateCompliancePolicyResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy",
        REP_A_TOK,
        true,
        &UpdateCompliancePolicyRequest {
            privacy_profile: "standard".into(),
            presets: vec!["default".into()],
            override_legal_basis: Some("Legal basis A".into()),
            capture_level: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        a_completed.retention.into_option().unwrap().privacy_profile,
        "standard"
    );

    let (st, ws_b_still_wc): (_, GetComplianceWorkspaceResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetComplianceWorkspace",
        TENANT_B_TOK,
        false,
        &GetComplianceWorkspaceRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        ws_b_still_wc
            .retention
            .into_option()
            .unwrap()
            .privacy_profile,
        "works-council"
    );

    // 2. CompleteFirstRun sets only org-default's target mode and never edits a device record.
    let (st, fr_a): (_, CompleteFirstRunResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/CompleteFirstRun",
        ALICE_TOK,
        true,
        &CompleteFirstRunRequest {
            profile: "protected".into(),
            confirm_protection: true,
            step_up_enabled: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(fr_a.first_run.as_option().expect("first run a").confirmed);

    let (st, ws_b_fr): (_, GetComplianceWorkspaceResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetComplianceWorkspace",
        TENANT_B_TOK,
        false,
        &GetComplianceWorkspaceRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !ws_b_fr
            .first_run
            .as_option()
            .expect("first run b")
            .confirmed
    );
    {
        let g = state.inner.read().await;
        assert_eq!(
            g.devices
                .iter()
                .find(|d| d.id == "dev-alpha-iso")
                .unwrap()
                .install_profile,
            InstallProfile::User
        );
        assert_eq!(
            g.devices
                .iter()
                .find(|d| d.id == "dev-beta-iso")
                .unwrap()
                .install_profile,
            InstallProfile::User
        );
    }

    // 3. ExportComplianceArtifact & PushGrcEvidence disclosures stay scoped to caller org.
    let (st, _): (_, ExportComplianceArtifactResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ExportComplianceArtifact",
        ALICE_TOK,
        true,
        &ExportComplianceArtifactRequest {
            format: "oscal-component".into(),
            framework_id: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _): (_, PushGrcEvidenceResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/PushGrcEvidence",
        ALICE_TOK,
        true,
        &PushGrcEvidenceRequest {
            target: "ciso-assistant".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, ws_a_after_export): (_, GetComplianceWorkspaceResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetComplianceWorkspace",
        ALICE_TOK,
        false,
        &GetComplianceWorkspaceRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        ws_a_after_export
            .disclosures
            .iter()
            .any(|d| d.kind == "export" && d.actor == "alice@acme.example")
    );

    let (st, ws_b_after_export): (_, GetComplianceWorkspaceResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetComplianceWorkspace",
        TENANT_B_TOK,
        false,
        &GetComplianceWorkspaceRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !ws_b_after_export
            .disclosures
            .iter()
            .any(|d| d.actor == "alice@acme.example" || d.kind == "export")
    );
    assert!(
        ws_b_after_export
            .connectors
            .iter()
            .all(|c| c.queued_items == 0)
    );

    // 4. LegalHold & Reidentification isolation across tenants.
    let (st, hold_a_resp): (_, CreateLegalHoldResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/CreateLegalHold",
        ALICE_TOK,
        true,
        &CreateLegalHoldRequest {
            matter_ref: "M-ISO-A".into(),
            reason: "Tenant A hold".into(),
            pseudonym_or_session: "prn_alpha_iso".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hold_a_id = hold_a_resp.hold.into_option().expect("hold a").hold_id;

    let (st_cross_hold, _) = post_raw_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveLegalHold",
        Some(TENANT_B_TOK),
        true,
        &ApproveLegalHoldRequest {
            hold_id: hold_a_id.clone(),
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st_cross_hold, StatusCode::NOT_FOUND);

    // Org B requesting re-identification on Org A's pseudonym never discloses Org A's user.
    let (st, reid_b_resp): (_, RequestReidentificationResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/RequestReidentification",
        TENANT_B_TOK,
        true,
        &RequestReidentificationRequest {
            pseudonym_id: "prn_alpha_iso".into(),
            reason: "Cross-org probe".into(),
            legal_basis: "Art. 6(1)(f)".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let reid_b_id = reid_b_resp
        .request
        .into_option()
        .expect("reid b")
        .request_id;
    let (st, _): (_, ApproveReidentificationResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveReidentification",
        DPO_B_TOK,
        true,
        &ApproveReidentificationRequest {
            request_id: reid_b_id.clone(),
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _): (_, ApproveReidentificationResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveReidentification",
        DPO_B2_TOK,
        true,
        &ApproveReidentificationRequest {
            request_id: reid_b_id.clone(),
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, reid_b_done): (_, ApproveReidentificationResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveReidentification",
        REP_B_TOK,
        true,
        &ApproveReidentificationRequest {
            request_id: reid_b_id,
            note: None,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let resolved_b = reid_b_done
        .request
        .into_option()
        .expect("resolved b")
        .resolved_identity
        .unwrap_or_default();
    assert!(!resolved_b.contains("Alpha Iso"));
    assert!(!resolved_b.contains("alpha-iso@acme.example"));

    // 5. Provider workspace acting-as session and ring promotion isolation (even for same principal_id).
    let (st, switched_shared_a): (_, SwitchProviderOrgResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/SwitchProviderOrg",
        SHARED_A_TOK,
        true,
        &SwitchProviderOrgRequest {
            org_id: Some("org-acme-core".into()),
            reason: Some("Tenant A delegation".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        switched_shared_a.acting_as_org_id.as_deref(),
        Some("org-acme-core")
    );

    let (st, prov_shared_b): (_, GetProviderWorkspaceResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetProviderWorkspace",
        SHARED_B_TOK,
        false,
        &GetProviderWorkspaceRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(prov_shared_b.acting_as_org_id.is_none());
    let beta_findings_sum: u32 = prov_shared_b.orgs.iter().map(|o| o.open_findings).sum();
    let (st, prov_shared_a): (_, GetProviderWorkspaceResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetProviderWorkspace",
        SHARED_A_TOK,
        false,
        &GetProviderWorkspaceRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let alpha_acme_findings = prov_shared_a
        .orgs
        .iter()
        .find(|o| o.org_id == "org-acme-core")
        .unwrap()
        .open_findings;
    assert!(alpha_acme_findings >= 1);
    assert_eq!(beta_findings_sum, 1);

    let (st, promoted_a): (_, AdvanceProviderRingResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/AdvanceProviderRing",
        ALICE_TOK,
        true,
        &AdvanceProviderRingRequest {
            ring: "canary".into(),
            target_version: "1.3.0".into(),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        promoted_a
            .ring
            .into_option()
            .expect("ring a")
            .target_version,
        "1.3.0"
    );

    let (st, prov_b_after_ring): (_, GetProviderWorkspaceResponse) = post_json(
        &console_app,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/GetProviderWorkspace",
        TENANT_B_TOK,
        false,
        &GetProviderWorkspaceRequest::default(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let canary_b = prov_b_after_ring
        .rings
        .iter()
        .find(|r| r.ring == "canary")
        .expect("canary ring b");
    assert_eq!(canary_b.target_version, "1.2.0");
}
