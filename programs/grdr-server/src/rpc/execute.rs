// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Execution, replay, confirmation enforcement, and sensitive-read audit orchestration for Connect RPCs.

use std::future::Future;

use axum::body::{Body, to_bytes};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, Uri, header};
use axum::response::Response;
use buffa::{Message, MessageName};
use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_proto::common::{AuditClass, IdempotencyLevel, MethodDescriptor, RevisionMeta};

use crate::auth::{AuthContext, AuthPlane};
use crate::confirm::{ConfirmRequestTarget, try_preview_rpc, verify_rpc_execution};
use crate::connect_codec::{
    decode_connect_prost_request, decode_connect_request, encode_connect_prost_response,
    encode_connect_response,
};
use crate::connect_error::{
    ApiError, CODE_API_BAD_REQUEST, WireEncoding, apply_common_headers, encode_connect_error,
};
use crate::store::AppState;
use crate::store::access_audit::AccessChannel;

use super::AuditedResponse;
use super::access;
use super::contract::{self, Replay, RpcContract};

pub(super) trait WireRequest: ConfirmRequestTarget + Sized + Send + 'static {
    fn decode_connect(
        desc: &MethodDescriptor,
        http_method: &Method,
        headers: &HeaderMap,
        uri: &Uri,
        body: &axum::body::Bytes,
        max_json_depth: usize,
        max_body_bytes: usize,
    ) -> Result<(WireEncoding, Self), ApiError>;

    fn encode_proto(&self) -> Vec<u8>;

    fn audit_json(&self) -> serde_json::Value;
}

pub(super) trait WireResponse: Sized + Send + 'static {
    fn encode_connect(
        &self,
        encoding: WireEncoding,
        http_method: &Method,
        headers: &HeaderMap,
        request_id: &str,
        etag: Option<&str>,
    ) -> Response;

    fn audit_json(&self) -> serde_json::Value;
}

pub(super) struct BuffaMsg<T>(pub(super) T);

pub(super) struct ProstMsg<T>(pub(super) T);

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

impl<T: ConfirmRequestTarget> ConfirmRequestTarget for BuffaMsg<T> {
    fn preview_summary(&self, desc: &MethodDescriptor) -> String {
        self.0.preview_summary(desc)
    }

    fn expected_typed_name(&self) -> Option<String> {
        self.0.expected_typed_name()
    }
}

impl<T: ConfirmRequestTarget> ConfirmRequestTarget for ProstMsg<T> {
    fn preview_summary(&self, desc: &MethodDescriptor) -> String {
        self.0.preview_summary(desc)
    }

    fn expected_typed_name(&self) -> Option<String> {
        self.0.expected_typed_name()
    }
}

impl<T> WireRequest for BuffaMsg<T>
where
    T: Message
        + MessageName
        + DeserializeOwned
        + Serialize
        + ConfirmRequestTarget
        + Default
        + Send
        + 'static,
{
    fn decode_connect(
        desc: &MethodDescriptor,
        http_method: &Method,
        headers: &HeaderMap,
        uri: &Uri,
        body: &axum::body::Bytes,
        max_json_depth: usize,
        max_body_bytes: usize,
    ) -> Result<(WireEncoding, Self), ApiError> {
        decode_connect_request::<T>(
            desc,
            http_method,
            headers,
            uri,
            body,
            max_json_depth,
            max_body_bytes,
        )
        .map(|(enc, msg)| (enc, Self(msg)))
    }

    fn encode_proto(&self) -> Vec<u8> {
        self.0.encode_to_vec()
    }

    fn audit_json(&self) -> serde_json::Value {
        serde_json::to_value(&self.0).unwrap_or(serde_json::Value::Null)
    }
}

impl<T> WireResponse for BuffaMsg<T>
where
    T: Message + Serialize + Send + 'static,
{
    fn encode_connect(
        &self,
        encoding: WireEncoding,
        http_method: &Method,
        headers: &HeaderMap,
        request_id: &str,
        etag: Option<&str>,
    ) -> Response {
        encode_connect_response(encoding, http_method, headers, request_id, etag, &self.0)
    }

    fn audit_json(&self) -> serde_json::Value {
        serde_json::to_value(&self.0).unwrap_or(serde_json::Value::Null)
    }
}

impl<T> WireRequest for ProstMsg<T>
where
    T: prost::Message
        + DeserializeOwned
        + Serialize
        + ConfirmRequestTarget
        + Default
        + Send
        + 'static,
{
    fn decode_connect(
        desc: &MethodDescriptor,
        http_method: &Method,
        headers: &HeaderMap,
        uri: &Uri,
        body: &axum::body::Bytes,
        max_json_depth: usize,
        max_body_bytes: usize,
    ) -> Result<(WireEncoding, Self), ApiError> {
        decode_connect_prost_request::<T>(
            desc,
            http_method,
            headers,
            uri,
            body,
            max_json_depth,
            max_body_bytes,
        )
        .map(|(enc, msg)| (enc, Self(msg)))
    }

    fn encode_proto(&self) -> Vec<u8> {
        self.0.encode_to_vec()
    }

    fn audit_json(&self) -> serde_json::Value {
        serde_json::to_value(&self.0).unwrap_or(serde_json::Value::Null)
    }
}

impl<T> WireResponse for ProstMsg<T>
where
    T: prost::Message + Serialize + Send + 'static,
{
    fn encode_connect(
        &self,
        encoding: WireEncoding,
        http_method: &Method,
        headers: &HeaderMap,
        request_id: &str,
        etag: Option<&str>,
    ) -> Response {
        encode_connect_prost_response(encoding, http_method, headers, request_id, etag, &self.0)
    }

    fn audit_json(&self) -> serde_json::Value {
        serde_json::to_value(&self.0).unwrap_or(serde_json::Value::Null)
    }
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
        Req: WireRequest,
        Resp: WireResponse,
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

        let max_body_bytes = parts
            .extensions
            .get::<crate::auth::ServerSecurityConfig>()
            .map_or(state.limits.server.rest.max_body_bytes, |cfg| {
                cfg.max_body_bytes
            });
        let (enc, req_msg) = match Req::decode_connect(
            self.desc,
            &parts.method,
            &parts.headers,
            &parts.uri,
            &bytes,
            state.limits.server.rest.json_max_depth,
            max_body_bytes,
        ) {
            Ok(pair) => pair,
            Err(err) => return fail(&err),
        };

        let canonical_bytes = req_msg.encode_proto();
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
        Req: WireRequest,
        Resp: WireResponse,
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
        let audited_request =
            (desc.audit == AuditClass::SensitiveRead).then(|| req_msg.audit_json());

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
            let response = done.response.audit_json();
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
        Req: WireRequest,
        Resp: WireResponse,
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
            Ok((resp_msg, rev)) => resp_msg.encode_connect(
                enc,
                &parts.method,
                &parts.headers,
                &call.request_id,
                rev.as_ref().map(|r| r.etag.as_str()),
            ),
            Err(failure) => encode_connect_error(enc, &call.request_id, &failure.into_error()),
        };
        if call.desc.no_store {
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
