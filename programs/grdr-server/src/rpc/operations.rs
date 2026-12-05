// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr.api.operations.v1alpha1.OperationsService` (AIP-151): the organisation's long-running
//! server work from the job journal.

use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use axum::routing::{get, post};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use grdr_crypto::{open_token, seal_token};
use grdr_ports::{JobRecord, JobState};
use grdr_proto::api::operations::{
    CancelOperationRequest, CancelOperationResponse, GetOperationRequest, GetOperationResponse,
    ListOperationsRequest, ListOperationsResponse, Operation, OperationError, OperationState,
    WaitOperationRequest, WaitOperationResponse,
};
use grdr_proto::common::PageInfo;

use crate::aip::pagination::{PAGE_TOKEN_TTL_SECS, PageBounds};
use crate::auth::AuthContext;
use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::rpc::run_rpc_ctx;
use crate::store::AppState;
use crate::store::operations::{OperationJournal, is_terminal, operation_not_found};

const NAME_PREFIX: &str = "operations/";
const CURSOR_DOMAIN: &str = "operations-cursor";
const LIST_METHOD: &str = "ListOperations";

/// Where the next page of ListOperations starts: below this job id.
#[derive(Serialize, Deserialize)]
struct Cursor {
    before_id: String,
    exp_unix: i64,
}

pub async fn get_operation(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.operations.v1alpha1.OperationsService/GetOperation",
        state,
        request,
        |state, auth, req: GetOperationRequest| async move {
            let id = job_id(&req.name)?;
            let job = OperationJournal::new(&state.kv, &state.limits)
                .get(&auth.tenant_id, id)?
                .ok_or_else(|| operation_not_found(id))?;
            Ok((
                GetOperationResponse {
                    operation: Some(to_operation(job)),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn list_operations(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.operations.v1alpha1.OperationsService/ListOperations",
        state,
        request,
        |state, auth, req: ListOperationsRequest| async move {
            let size = PageBounds::from_limits(&state.limits.server.rest).effective(req.page_size);
            let aad = cursor_aad(&auth);
            let before = open_cursor(&state, &aad, &req.page_token)?;
            let mut jobs = OperationJournal::new(&state.kv, &state.limits).list(
                &auth.tenant_id,
                before.as_deref(),
                size.saturating_add(1),
            )?;
            let has_more = jobs.len() > size;
            jobs.truncate(size);
            let next_page_token = match jobs.last() {
                Some(last) if has_more => seal_cursor(&state, &aad, &last.id)?,
                _ => String::new(),
            };
            Ok((
                ListOperationsResponse {
                    operations: jobs.into_iter().map(to_operation).collect(),
                    page_info: Some(PageInfo {
                        next_page_token,
                        has_more,
                        ..PageInfo::default()
                    }),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn cancel_operation(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.operations.v1alpha1.OperationsService/CancelOperation",
        state,
        request,
        |state, auth, req: CancelOperationRequest| async move {
            let id = job_id(&req.name)?;
            let job = OperationJournal::new(&state.kv, &state.limits)
                .cancel(&auth, id)
                .await?;
            Ok((
                CancelOperationResponse {
                    operation: Some(to_operation(job)),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn wait_operation(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.operations.v1alpha1.OperationsService/WaitOperation",
        state,
        request,
        |state, auth, req: WaitOperationRequest| async move {
            let id = job_id(&req.name)?;
            let rpc = &state.limits.server.rpc;
            let wait_ms = match u64::from(req.timeout_ms) {
                0 => rpc.operation_wait_max_ms,
                asked => asked.min(rpc.operation_wait_max_ms),
            };
            let poll = Duration::from_millis(rpc.operation_wait_poll_ms);
            let start = Instant::now();
            let deadline = start
                .checked_add(Duration::from_millis(wait_ms))
                .unwrap_or(start);
            let journal = OperationJournal::new(&state.kv, &state.limits);
            loop {
                let job = journal
                    .get(&auth.tenant_id, id)?
                    .ok_or_else(|| operation_not_found(id))?;
                let now = Instant::now();
                if is_terminal(&job.state) || now >= deadline {
                    return Ok((
                        WaitOperationResponse {
                            operation: Some(to_operation(job)),
                        },
                        None,
                    ));
                }
                tokio::time::sleep(poll.min(deadline.saturating_duration_since(now))).await;
            }
        },
    )
    .await
}

/// The service's Connect routes; the console listener mounts them behind its authentication.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/grdr.api.operations.v1alpha1.OperationsService/GetOperation",
            get(get_operation).post(get_operation),
        )
        .route(
            "/grdr.api.operations.v1alpha1.OperationsService/ListOperations",
            get(list_operations).post(list_operations),
        )
        .route(
            "/grdr.api.operations.v1alpha1.OperationsService/CancelOperation",
            post(cancel_operation),
        )
        .route(
            "/grdr.api.operations.v1alpha1.OperationsService/WaitOperation",
            get(wait_operation).post(wait_operation),
        )
}

/// The job id an AIP-122 name `operations/{id}` or a bare id names.
fn job_id(name: &str) -> Result<&str, ApiError> {
    let name = name.trim();
    let id = name.strip_prefix(NAME_PREFIX).unwrap_or(name);
    if id.is_empty() || id.contains('/') {
        return Err(ApiError::invalid_argument(
            CODE_API_BAD_REQUEST,
            "INVALID_OPERATION_NAME",
            "The operation name must be `operations/{id}`.",
            "Send the name a ListOperations or GetOperation response returned.",
        ));
    }
    Ok(id)
}

pub(crate) fn to_operation(job: JobRecord) -> Operation {
    let (state, finished_at_ms, error) = match job.state {
        JobState::Queued => (OperationState::Queued, 0, None),
        JobState::Running { .. } => (OperationState::Running, 0, None),
        JobState::Completed { finished_at_ms } => (OperationState::Succeeded, finished_at_ms, None),
        JobState::Failed {
            error_code,
            message,
            finished_at_ms,
        } => (
            OperationState::Failed,
            finished_at_ms,
            Some(OperationError {
                code: error_code,
                message,
            }),
        ),
        JobState::Cancelled { finished_at_ms } => (OperationState::Cancelled, finished_at_ms, None),
    };
    Operation {
        name: format!("{NAME_PREFIX}{}", job.id),
        kind: job.kind,
        done: !matches!(state, OperationState::Queued | OperationState::Running),
        state: state as i32,
        error,
        not_before_ms: job.not_before_ms,
        finished_at_ms,
        attempts: job.attempts,
    }
}

/// A page token is bound to the organisation, the principal and the method, so it cannot be
/// replayed by anyone else (AIP-158).
fn cursor_aad(auth: &AuthContext) -> Vec<u8> {
    format!(
        "tenant={}|principal={}|method={LIST_METHOD}",
        auth.tenant_id, auth.principal_id
    )
    .into_bytes()
}

fn seal_cursor(state: &AppState, aad: &[u8], before_id: &str) -> Result<String, ApiError> {
    let cursor = Cursor {
        before_id: before_id.to_owned(),
        exp_unix: Timestamp::now()
            .as_second()
            .saturating_add(PAGE_TOKEN_TTL_SECS),
    };
    let bytes = serde_json::to_vec(&cursor).map_err(|_| page_token_invalid())?;
    seal_token(&state.page_key, CURSOR_DOMAIN, aad, &bytes).map_err(|_| page_token_invalid())
}

fn open_cursor(state: &AppState, aad: &[u8], token: &str) -> Result<Option<String>, ApiError> {
    if token.trim().is_empty() {
        return Ok(None);
    }
    let bytes = open_token(&state.page_key, CURSOR_DOMAIN, aad, token.trim())
        .map_err(|_| page_token_invalid())?;
    let cursor: Cursor = serde_json::from_slice(&bytes).map_err(|_| page_token_invalid())?;
    if Timestamp::now().as_second() > cursor.exp_unix {
        return Err(page_token_invalid());
    }
    Ok(Some(cursor.before_id))
}

fn page_token_invalid() -> ApiError {
    crate::aip::pagination::PaginationError::PageTokenInvalid.into()
}
