// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Execution, replay, confirmation enforcement, and sensitive-read audit orchestration for Connect RPCs.

use std::future::Future;

use axum::RequestExt as _;
use axum::body::{Body, to_bytes};
use axum::http::Request;
use axum::http::request::Parts;
use axum::http::{HeaderValue, header};
use axum::response::Response;
use grdr_proto::common::{AuditClass, IdempotencyLevel, MethodDescriptor, RevisionMeta};
use prost::Message;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::confirm::{ConfirmRequestTarget, try_preview_rpc, verify_rpc_execution};
use crate::connect_codec::{
    decode_connect_request, encode_connect_response, extract_request_id, negotiate_encoding,
};
use crate::connect_error::{
    ApiError, CODE_API_BAD_REQUEST, WireEncoding, apply_common_headers, encode_connect_error,
};
use crate::store::access_audit::AccessChannel;

use super::access;
use super::authorize::authorize_descriptor;
use super::contract::{self, Replay, RpcContract};
use super::{
    AuditedResponse, PUBLIC_HEALTH_PATH, PUBLIC_HEALTH_PRINCIPAL_ID, RpcState,
    permission_denied_err,
};

/// One call past authorisation and its quota.
struct Call {
    desc: &'static MethodDescriptor,
    auth: AuthContext,
    rpc_contract: RpcContract,
    request_id: String,
    encoding: WireEncoding,
}

/// A decoded call past its replay lookup.
struct Execution<S> {
    call: Call,
    state: S,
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

#[allow(clippy::result_large_err)]
fn parse_rpc_request(
    request: Request<Body>,
) -> Result<(Parts, Body, String, WireEncoding), Response> {
    let (parts, body) = request.with_limited_body().into_parts();
    let request_id = extract_request_id(&parts.headers);
    let encoding = match negotiate_encoding(&parts.method, &parts.headers, &parts.uri) {
        Ok(enc) => enc,
        Err(err) => return Err(encode_connect_error(WireEncoding::Json, &request_id, &err)),
    };
    Ok((parts, body, request_id, encoding))
}

pub(super) async fn serve_descriptor_request<S, Req, Resp, F, Fut>(
    desc: &'static MethodDescriptor,
    state: S,
    request: Request<Body>,
    handler: F,
) -> Response
where
    S: RpcState + Clone + Send + Sync + 'static,
    Req: Message + DeserializeOwned + Serialize + ConfirmRequestTarget + Default + Send + 'static,
    Resp: Message + Serialize + Default + Send + 'static,
    F: FnOnce(S, AuthContext, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<AuditedResponse<Resp>, ApiError>> + Send + 'static,
{
    let (parts, body, request_id, encoding) = match parse_rpc_request(request) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };
    serve_descriptor_parts(desc, state, parts, body, request_id, encoding, handler).await
}

pub(super) async fn serve_descriptor_parts<S, Req, Resp, F, Fut>(
    desc: &'static MethodDescriptor,
    state: S,
    parts: Parts,
    body: Body,
    request_id: String,
    encoding: WireEncoding,
    handler: F,
) -> Response
where
    S: RpcState + Clone + Send + Sync + 'static,
    Req: Message + DeserializeOwned + Serialize + ConfirmRequestTarget + Default + Send + 'static,
    Resp: Message + Serialize + Default + Send + 'static,
    F: FnOnce(S, AuthContext, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<AuditedResponse<Resp>, ApiError>> + Send + 'static,
{
    let method_path = desc.path;

    let public = method_path == PUBLIC_HEALTH_PATH;
    let auth = if public {
        AuthContext {
            principal_id: PUBLIC_HEALTH_PRINCIPAL_ID.into(),
            tenant_id: String::new(),
            plane: AuthPlane::Console,
            kind: PrincipalKind::ServiceAccount,
            roles: Vec::new(),
            token_scopes: None,
            sponsor: None,
            confirmation: ConfirmAssertion::None,
        }
    } else if let Some(ctx) = parts.extensions.get::<AuthContext>().cloned() {
        ctx
    } else if desc.permission == crate::access::perm::POLICY_DRAFT_WRITE {
        return encode_connect_error(
            encoding,
            &request_id,
            &crate::store::policy_ops::policy_subject_required().into(),
        );
    } else {
        return encode_connect_error(
            encoding,
            &request_id,
            &ApiError::unauthenticated(
                "Missing server authentication context.",
                "Authenticate via Bearer token before invoking this RPC.",
            ),
        );
    };

    if !public
        && auth.plane == AuthPlane::Console
        && !matches!(
            parts.extensions.get::<grdr_ports::TenantCtx>(),
            Some(grdr_ports::TenantCtx::Single(ctx))
                if Some(ctx.organisation_id()) == state.organisation()
                    && ctx.organisation_id().as_str() == auth.tenant_id
        )
    {
        return encode_connect_error(
            encoding,
            &request_id,
            &permission_denied_err(
                "The request has no matching organisation context.",
                "Authenticate to the organisation before using its API.",
            ),
        );
    }
    if desc.permission == crate::access::perm::POLICY_DRAFT_WRITE
        && auth.principal_id.trim().is_empty()
    {
        return encode_connect_error(
            encoding,
            &request_id,
            &crate::store::policy_ops::policy_subject_required().into(),
        );
    }

    if !public
        && let Err(err) = authorize_descriptor(desc, &auth, state.role_source(), &parts.headers)
    {
        return encode_connect_error(encoding, &request_id, &err);
    }

    let Some(rpc_contract) = parts.extensions.get::<RpcContract>().cloned() else {
        return encode_connect_error(encoding, &request_id, &contract::contract_missing());
    };
    let quota = match rpc_contract.admit(state.limits(), desc, &auth).await {
        Ok(quota) => quota,
        Err(refused) => {
            let response =
                encode_connect_error(encoding, &request_id, &contract::rate_limited(&refused));
            return contract::with_quota(response, Some(&refused), state.limits());
        }
    };

    let limits = state.limits().clone();
    let call = Call {
        desc,
        auth,
        rpc_contract,
        request_id,
        encoding,
    };
    let response = call.serve(state, parts, body, handler).await;
    contract::with_quota(response, quota.as_ref(), &limits)
}

impl Call {
    async fn serve<S, Req, Resp, F, Fut>(
        self,
        state: S,
        parts: Parts,
        body: Body,
        handler: F,
    ) -> Response
    where
        S: RpcState + Clone + Send + Sync + 'static,
        Req: Message
            + DeserializeOwned
            + Serialize
            + ConfirmRequestTarget
            + Default
            + Send
            + 'static,
        Resp: Message + Serialize + Default + Send + 'static,
        F: FnOnce(S, AuthContext, Req) -> Fut + Send + 'static,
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
                    state.limits(),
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

    /// The method itself: under its collection's write lock for a mutation, with `If-Match`
    /// checked and the write revision moved on, and for a sensitive read its `audit.access`
    /// record before the data is returned.
    async fn execute<S, Req, Resp, F, Fut>(
        &self,
        state: &S,
        parts: &Parts,
        canonical_bytes: &[u8],
        req_msg: Req,
        handler: F,
    ) -> Result<(Resp, Option<RevisionMeta>), ExecuteFailure>
    where
        S: RpcState + Clone,
        Req: Message + Serialize + ConfirmRequestTarget,
        Resp: Message + Serialize,
        F: FnOnce(S, AuthContext, Req) -> Fut,
        Fut: Future<Output = Result<AuditedResponse<Resp>, ApiError>>,
    {
        let desc = self.desc;
        let mutation = desc.idempotency != IdempotencyLevel::NoSideEffects;
        let operator_plane = self.auth.plane == AuthPlane::Operator;
        let writes = (mutation && !operator_plane)
            .then_some(desc.collection)
            .flatten();
        let app = state.app_state();
        let _write_lock = match (writes, app) {
            (Some(collection), Some(app)) => Some(
                app.write_realm(self.auth.plane)
                    .lock(&self.auth.tenant_id, collection)
                    .await,
            ),
            _ => None,
        };
        if mutation
            && !operator_plane
            && let Some(app) = app
        {
            contract::check_if_match(app, desc, &self.auth, &parts.headers)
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

        if let (Some(collection), Some(app)) = (writes, app)
            && let Err(err) = app
                .write_realm(self.auth.plane)
                .advance(&self.auth.tenant_id, collection)
        {
            tracing::error!(code = %err.code, method = desc.method, "write revision not advanced");
        }
        if !operator_plane
            && let Some(app) = app
            && let Some(ev) = confirm_evidence
            && !call_auth.confirmation.was_audit_recorded()
        {
            app.record_confirmed_action_audit(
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

impl<S: RpcState + Clone> Execution<S> {
    async fn run<Req, Resp, F, Fut>(self, req_msg: Req, handler: F) -> Response
    where
        Req: Message + Serialize + ConfirmRequestTarget,
        Resp: Message + Serialize,
        F: FnOnce(S, AuthContext, Req) -> Fut,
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
        if call.desc.no_store {
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        match replay {
            Replay::Record { composite, request } => {
                call.rpc_contract
                    .finish_replay(
                        state.limits(),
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
