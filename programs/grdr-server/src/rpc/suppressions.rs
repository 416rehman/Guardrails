// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;

use grdr_model::{ProtoTimestamp, Suppression, SuppressionScope};
use grdr_proto::api::response::{
    CreateSuppressionRequest, CreateSuppressionResponse, DeleteSuppressionRequest,
    DeleteSuppressionResponse, ListSuppressionsRequest, ListSuppressionsResponse,
    RenewSuppressionRequest, RenewSuppressionResponse,
};
use grdr_proto::buffa_types::Timestamp as BuffaTimestamp;
use grdr_proto::common::CollectionKind;
use grdr_proto::generated::grdr::finding::v1alpha1::{
    Suppression as WireSuppression, SuppressionScope as WireSuppressionScope,
};

use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::rpc::{revision_for_ctx, run_rpc_ctx};
use crate::store::AppState;
use crate::store::surfaces_suppressions::{CreateSuppressionInput, RenewSuppressionInput};

fn ts_to_wire(ts: Option<ProtoTimestamp>) -> Option<BuffaTimestamp> {
    ts.map(|t| BuffaTimestamp {
        seconds: t.seconds,
        nanos: t.nanos,
        ..Default::default()
    })
}

fn ts_from_wire(ts: Option<BuffaTimestamp>) -> Option<ProtoTimestamp> {
    ts.map(|t| ProtoTimestamp {
        seconds: t.seconds,
        nanos: t.nanos,
    })
}

fn scope_from_wire(scope: WireSuppressionScope) -> SuppressionScope {
    SuppressionScope {
        observable: scope.observable,
        agent_type: scope.agent_type,
        group_id: scope.group_id,
        device_id: scope.device_id,
    }
}

fn scope_to_wire(scope: SuppressionScope) -> WireSuppressionScope {
    WireSuppressionScope {
        observable: scope.observable,
        agent_type: scope.agent_type,
        group_id: scope.group_id,
        device_id: scope.device_id,
        ..Default::default()
    }
}

fn suppression_to_wire(s: Suppression) -> WireSuppression {
    WireSuppression {
        suppression_id: s.suppression_id,
        rule_id: s.rule_id,
        scope_digest: s.scope_digest,
        owner: s.owner,
        justification: s.justification,
        expires_at: ts_to_wire(s.expires_at).into(),
        org_id: s.org_id,
        scope: s.scope.map(scope_to_wire).into(),
        created_at: ts_to_wire(s.created_at).into(),
        renewed_at: ts_to_wire(s.renewed_at).into(),
        renewal_count: s.renewal_count,
        suppressed_count: s.suppressed_count,
        last_matched_at: ts_to_wire(s.last_matched_at).into(),
        approver_id: s.approver_id,
        ..Default::default()
    }
}

pub async fn list_suppressions(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.response.v1alpha1.ResponseService/ListSuppressions",
        state,
        request,
        |state, auth, req: ListSuppressionsRequest| async move {
            let rev = revision_for_ctx(&state, &auth, CollectionKind::Suppressions, "suppressions");
            let suppressions = state
                .list_suppressions(&auth.tenant_id, req.rule_id.as_deref(), req.include_expired)
                .await
                .into_iter()
                .map(suppression_to_wire)
                .collect();
            Ok((
                ListSuppressionsResponse {
                    suppressions,
                    revision: Some(rev.clone()).into(),
                    ..Default::default()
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
            let scope = req
                .scope
                .into_option()
                .map(scope_from_wire)
                .ok_or_else(|| {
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
                        expires_at: ts_from_wire(req.expires_at.into_option()),
                        owner: req.owner,
                        approver_id: req.approver_id,
                        receipt_ref: req.receipt_ref,
                    },
                )
                .await?;
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                CreateSuppressionResponse {
                    suppression: Some(suppression_to_wire(suppression)).into(),
                    ..Default::default()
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
                        expires_at: ts_from_wire(req.expires_at.into_option()),
                        justification: req.justification,
                        approver_id: req.approver_id,
                    },
                )
                .await?;
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                RenewSuppressionResponse {
                    suppression: Some(suppression_to_wire(suppression)).into(),
                    ..Default::default()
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
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((DeleteSuppressionResponse::default(), None))
        },
    )
    .await
}
