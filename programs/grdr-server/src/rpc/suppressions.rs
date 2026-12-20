// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;

use grdr_proto::api::response::{
    CreateSuppressionRequest, CreateSuppressionResponse, DeleteSuppressionRequest,
    DeleteSuppressionResponse, ListSuppressionsRequest, ListSuppressionsResponse,
    RenewSuppressionRequest, RenewSuppressionResponse,
};
use grdr_proto::common::CollectionKind;

use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::rpc::{revision_for_ctx, run_rpc_ctx};
use crate::store::AppState;
use crate::store::surfaces_suppressions::{CreateSuppressionInput, RenewSuppressionInput};

pub async fn list_suppressions(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/ListSuppressions",
        state,
        request,
        |state, auth, req: ListSuppressionsRequest| async move {
            let rev = revision_for_ctx(&state, &auth, CollectionKind::Suppressions, "suppressions");
            let suppressions = state
                .list_suppressions(&auth.tenant_id, req.rule_id.as_deref(), req.include_expired)
                .await;
            Ok((
                ListSuppressionsResponse {
                    suppressions,
                    revision: Some(rev.clone()),
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn create_suppression(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/CreateSuppression",
        state,
        request,
        |state, auth, req: CreateSuppressionRequest| async move {
            let scope = req.scope.ok_or_else(|| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "MISSING_SUPPRESSION_SCOPE",
                    "A suppression needs a scope.",
                    "Scope it to a file or host, an agent, a group or a device.",
                )
            })?;
            let suppression = state
                .create_suppression(
                    &auth,
                    CreateSuppressionInput {
                        rule_id: req.rule_id,
                        scope,
                        justification: req.justification,
                        expires_at: req.expires_at,
                        owner: req.owner,
                        approver_id: req.approver_id,
                    },
                )
                .await?;
            state.bump_revision(CollectionKind::Suppressions);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                CreateSuppressionResponse {
                    suppression: Some(suppression),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn renew_suppression(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/RenewSuppression",
        state,
        request,
        |state, auth, req: RenewSuppressionRequest| async move {
            let suppression = state
                .renew_suppression(
                    &auth,
                    RenewSuppressionInput {
                        suppression_id: req.suppression_id,
                        expires_at: req.expires_at,
                        justification: req.justification,
                        approver_id: req.approver_id,
                    },
                )
                .await?;
            state.bump_revision(CollectionKind::Suppressions);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                RenewSuppressionResponse {
                    suppression: Some(suppression),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn delete_suppression(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/DeleteSuppression",
        state,
        request,
        |state, auth, req: DeleteSuppressionRequest| async move {
            state
                .delete_suppression(&auth, &req.suppression_id, req.reason.as_deref())
                .await?;
            state.bump_revision(CollectionKind::Suppressions);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((DeleteSuppressionResponse {}, None))
        },
    )
    .await
}
