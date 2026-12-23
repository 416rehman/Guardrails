// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;

use grdr_model::proto_conv::{
    browser_eval_to_proto, dry_run_to_proto, proto_to_action_class, proto_to_browser_dlp,
    proto_to_control_point, receipt_to_proto,
};
use grdr_model::{BrowserEvaluateRequest, DecideInput};
use grdr_proto::api::verdict::{
    EvaluateBrowserRequest, EvaluateDryRunRequest, EvaluateRequest, EvaluateResponse,
};
use grdr_proto::common::CollectionKind;

use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::routes::gitops::store::GitopsStore;
use crate::rpc::{run_rpc, run_rpc_ctx};
use crate::store::AppState;

pub async fn evaluate(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc(
        "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate",
        state,
        request,
        |state, req: EvaluateRequest| async move {
            let action_class = proto_to_action_class(req.action_class).ok_or_else(|| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "INVALID_ACTION_CLASS",
                    "Missing or unknown action_class.",
                    "Supply a valid ActionClass enum value.",
                )
            })?;
            let input = DecideInput {
                session_id: req.session_id,
                device_id: req.device_id,
                device_name: req.device_name,
                agent_name: req.agent_name,
                action_class,
                control_point: req.control_point.and_then(proto_to_control_point),
                target: req.target,
                summary: req.summary,
            };
            let receipt = state.evaluate_and_record(input).await?;
            state.bump_revision(CollectionKind::Sessions);
            state.bump_revision(CollectionKind::Approvals);
            state.bump_revision(CollectionKind::Findings);
            state.bump_revision(CollectionKind::Incidents);
            state.bump_revision(CollectionKind::Users);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                EvaluateResponse {
                    receipt: Some(receipt_to_proto(&receipt)),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn evaluate_dry_run(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateDryRun",
        state,
        request,
        |state, auth, req: EvaluateDryRunRequest| async move {
            let action_class = proto_to_action_class(req.action_class).ok_or_else(|| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "INVALID_ACTION_CLASS",
                    "Missing or unknown action_class.",
                    "Supply a valid ActionClass enum value.",
                )
            })?;
            let draft = match req
                .policy_change_id
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty())
            {
                Some(change_id) => {
                    let max_id_bytes = state.limits.server.detect.max_id_bytes;
                    if change_id.len() > max_id_bytes {
                        return Err(ApiError::invalid_argument(
                            CODE_API_BAD_REQUEST,
                            "INVALID_POLICY_CHANGE_ID",
                            format!("policy_change_id exceeds max_id_bytes ({max_id_bytes})."),
                            "Provide a valid PolicyChange identifier.",
                        ));
                    }
                    Some(
                        GitopsStore::new(&state)
                            .draft_packs(&state, &auth, change_id)
                            .await?,
                    )
                }
                None => None,
            };
            let input = DecideInput {
                session_id: req.session_id,
                device_id: req.device_id,
                device_name: None,
                agent_name: req.agent_name,
                action_class,
                control_point: req.control_point.and_then(proto_to_control_point),
                target: req.target,
                summary: None,
            };
            let mut receipt = state
                .evaluate_dry_run(&auth.tenant_id, input, draft)
                .await?;
            if !crate::access::permits(&state, &auth, crate::access::perm::SESSION_METADATA_READ) {
                receipt.grant_id = None;
            }
            Ok((dry_run_to_proto(&receipt), None))
        },
    )
    .await
}

pub async fn evaluate_browser(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateBrowser",
        state,
        request,
        |state, auth, req: EvaluateBrowserRequest| async move {
            let dlp_class = proto_to_browser_dlp(req.dlp_class).ok_or_else(|| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "INVALID_DLP_CLASS",
                    "Missing or unknown browser dlp_class.",
                    "Supply a valid BrowserDlpClass enum value.",
                )
            })?;
            let out = state
                .evaluate_browser(
                    &auth.tenant_id,
                    BrowserEvaluateRequest {
                        app_id: req.app_id,
                        domain: req.domain,
                        dlp_class,
                        file_extension: req.file_extension,
                        has_secret_match: req.has_secret_match,
                    },
                )
                .await?;
            state.bump_revision(CollectionKind::BrowserPolicies);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((browser_eval_to_proto(&out), None))
        },
    )
    .await
}
