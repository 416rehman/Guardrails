// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Execution, replay, confirmation enforcement, and sensitive-read audit orchestration for Connect RPCs.

use std::future::Future;

use axum::body::{Body, to_bytes};
use axum::http::request::Parts;
use axum::http::{HeaderValue, header};
use axum::response::Response;
use prost::Message;
use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_proto::common::{AuditClass, IdempotencyLevel, MethodDescriptor, RevisionMeta};

use crate::auth::{AuthContext, AuthPlane};
use crate::confirm::{ConfirmRequestTarget, try_preview_rpc, verify_rpc_execution};
use crate::connect_codec::{decode_connect_request, encode_connect_response};
use crate::connect_error::{
    ApiError, CODE_API_BAD_REQUEST, WireEncoding, apply_common_headers, encode_connect_error,
};
use crate::store::AppState;
use crate::store::access_audit::AccessChannel;

use super::AuditedResponse;
use super::access;
use super::contract::{self, Replay, RpcContract};

/// One call past authorisation and its quota.
pub(super) struct Call {
    pub(super) desc: &'static MethodDescriptor,
    pub(super) auth: AuthContext,
    pub(super) rpc_contract: RpcContract,
    pub(super) request_id: String,
    pub(super) encoding: WireEncoding,
}

/// A decoded call past its replay lookup.
struct Execution {
    call: Call,
    state: AppState,
    parts: Parts,
    enc: WireEncoding,
    replay: Replay,
    canonical_bytes: Vec<u8>,
}

enum ExecuteFailure {
    PreExecution(ApiError),
    Handler(ApiError),
}

impl ExecuteFailure {
    fn should_abort_replay(&self) -> bool {
        match self {
            Self::PreExecution(_) => true,
            Self::Handler(err) => err.is_server_fault() || err.is_pre_execution_abort(),
        }
    }

    fn into_error(self) -> ApiError {
        match self {
            Self::PreExecution(err) | Self::Handler(err) => err,
        }
    }
}

impl Call {
    pub(super) async fn serve<Req, Resp, F, Fut>(
        self,
        state: AppState,
        parts: Parts,
        body: Body,
        handler: F,
    ) -> Response
    where
        Req: Message
            + DeserializeOwned
            + Serialize
            + ConfirmRequestTarget
            + Default
            + Send
            + 'static,
        Resp: Message + Serialize + Default + Send + 'static,
        F: FnOnce(AppState, AuthContext, Req) -> Fut + Send + 'static,
        Fut: Future<Output = Result<AuditedResponse<Resp>, ApiError>> + Send + 'static,
    {
        let fail = |err: &ApiError| {
            let mut response = encode_connect_error(self.encoding, &self.request_id, err);
            if self.desc.no_store {
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            }
            response
        };

        let bytes = match to_bytes(body, usize::MAX).await {
            Ok(b) => b,
            Err(e) => {
                return fail(&ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "BODY_TOO_LARGE",
                    format!("Request body read failed: {e}"),
                    "Reduce the request below the server's --max-body-bytes limit.",
                ));
            }
        };

        let (enc, req_msg) = match decode_connect_request::<Req>(
            self.desc,
            &parts.method,
            &parts.headers,
            &parts.uri,
            &bytes,
        ) {
            Ok(pair) => pair,
            Err(err) => return fail(&err),
        };

        let canonical_bytes = req_msg.encode_to_vec();
        if let Some(preview_res) = try_preview_rpc(
            &state,
            &self.auth,
            self.desc,
            &parts.headers,
            &canonical_bytes,
            &req_msg,
        ) {
            let mut response = preview_res.unwrap_or_else(|err| fail(&err));
            if self.desc.no_store {
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            }
            return response;
        }

        let mut replay = Replay::Untracked;
        if self.desc.idempotency != IdempotencyLevel::NoSideEffects {
            if let Err(err) = contract::refuse_validate_only(self.desc, &parts.headers) {
                return fail(&err);
            }
            replay = match self
                .rpc_contract
                .begin_replay(
                    &state.limits,
                    &self.auth,
                    self.desc,
                    &parts.headers,
                    enc,
                    &canonical_bytes,
                )
                .await
            {
                Ok(Replay::Stored(mut stored)) => {
                    apply_common_headers(stored.headers_mut(), &self.request_id, None);
                    return stored;
                }
                Ok(replay) => replay,
                Err(err) => return fail(&err),
            };
        }
        let recorded = matches!(replay, Replay::Record { .. });
        let (encoding, request_id) = (self.encoding, self.request_id.clone());
        let execution = Execution {
            call: self,
            state,
            parts,
            enc,
            replay,
            canonical_bytes,
        };
        if !recorded {
            return execution.run(req_msg, handler).await;
        }
        // A recorded call runs to its end even when the client goes away, so its key holds the
        // response and a retry replays it instead of running the change twice.
        tokio::spawn(execution.run(req_msg, handler))
            .await
            .unwrap_or_else(|_| {
                encode_connect_error(encoding, &request_id, &contract::contract_missing())
            })
    }

    async fn execute<Req, Resp, F, Fut>(
        &self,
        state: &AppState,
        parts: &Parts,
        canonical_bytes: &[u8],
        req_msg: Req,
        handler: F,
    ) -> Result<(Resp, Option<RevisionMeta>), ExecuteFailure>
    where
        Req: Message + Serialize + ConfirmRequestTarget,
        Resp: Message + Serialize,
        F: FnOnce(AppState, AuthContext, Req) -> Fut,
        Fut: Future<Output = Result<AuditedResponse<Resp>, ApiError>>,
    {
        let desc = self.desc;
        let mutation = desc.idempotency != IdempotencyLevel::NoSideEffects;
        let operator_plane = self.auth.plane == AuthPlane::Operator;
        let writes = (mutation && !operator_plane)
            .then_some(desc.collection)
            .flatten();
        let _write_lock = match writes {
            Some(collection) => Some(
                state
                    .write_realm(self.auth.plane)
                    .lock(&self.auth.tenant_id, collection)
                    .await,
            ),
            None => None,
        };
        if mutation && !operator_plane {
            contract::check_if_match(state, desc, &self.auth, &parts.headers)
                .map_err(ExecuteFailure::PreExecution)?;
        }
        let confirm_evidence = verify_rpc_execution(
            state,
            &self.auth,
            desc,
            &parts.headers,
            canonical_bytes,
            &req_msg,
        )
        .map_err(ExecuteFailure::PreExecution)?;
        let audited_request = (desc.audit == AuditClass::SensitiveRead)
            .then(|| serde_json::to_value(&req_msg).unwrap_or(serde_json::Value::Null));

        let mut call_auth = self.auth.clone();
        if let Some(ev) = &confirm_evidence {
            call_auth.confirmation = call_auth.confirmation.into_server_confirmed(ev.clone());
        }
        let done = handler(state.clone(), call_auth.clone(), req_msg)
            .await
            .map_err(ExecuteFailure::Handler)?;

        if let Some(collection) = writes
            && let Err(err) = state
                .write_realm(self.auth.plane)
                .advance(&self.auth.tenant_id, collection)
        {
            tracing::error!(code = %err.code, method = desc.method, "write revision not advanced");
        }
        if !operator_plane
            && let Some(ev) = confirm_evidence
            && !call_auth.confirmation.was_audit_recorded()
        {
            state
                .record_confirmed_action_audit(
                    &call_auth.tenant_id,
                    &call_auth.principal_id,
                    desc.method,
                    &ev.audit_note(),
                )
                .await
                .map_err(|err| ExecuteFailure::Handler(err.into()))?;
        }

        let audit_entry = if let Some(request) = audited_request {
            let response = serde_json::to_value(&done.response).unwrap_or(serde_json::Value::Null);
            let organisation = done
                .accessed_organisation
                .as_deref()
                .unwrap_or(&self.auth.tenant_id);
            Some(
                access::record_sensitive_read_for(
                    state,
                    desc,
                    &self.auth,
                    access::SensitiveRead {
                        organisation,
                        request_id: Some(&self.request_id),
                        channel: AccessChannel::Api,
                        request: &request,
                        response: &response,
                    },
                )
                .map_err(ExecuteFailure::Handler)?,
            )
        } else {
            None
        };
        if let Some(on_audited) = done.on_audited
            && let Err(err) = on_audited.await
        {
            if let Some(entry) = audit_entry {
                access::rollback_sensitive_read(state, entry);
            }
            return Err(ExecuteFailure::Handler(err));
        }
        Ok((done.response, done.revision))
    }
}

impl Execution {
    async fn run<Req, Resp, F, Fut>(self, req_msg: Req, handler: F) -> Response
    where
        Req: Message + Serialize + ConfirmRequestTarget,
        Resp: Message + Serialize,
        F: FnOnce(AppState, AuthContext, Req) -> Fut,
        Fut: Future<Output = Result<AuditedResponse<Resp>, ApiError>>,
    {
        let Execution {
            call,
            state,
            parts,
            enc,
            replay,
            canonical_bytes,
        } = self;
        let outcome = call
            .execute(&state, &parts, &canonical_bytes, req_msg, handler)
            .await;
        let abort_replay = outcome
            .as_ref()
            .is_err_and(ExecuteFailure::should_abort_replay);
        let mut response = match outcome {
            Ok((resp_msg, rev)) => encode_connect_response(
                enc,
                &parts.method,
                &parts.headers,
                &call.request_id,
                rev.as_ref().map(|r| r.etag.as_str()),
                &resp_msg,
            ),
            Err(failure) => encode_connect_error(enc, &call.request_id, &failure.into_error()),
        };
        if call.desc.no_store || contract::is_live_ticket_rpc(call.desc.path) {
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        match replay {
            Replay::Record { composite, request } => {
                call.rpc_contract
                    .finish_replay(
                        &state.limits,
                        &call.auth,
                        &composite,
                        &request,
                        call.desc.no_store,
                        abort_replay,
                        response,
                    )
                    .await
            }
            Replay::Untracked | Replay::Stored(_) => response,
        }
    }
}
