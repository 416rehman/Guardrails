// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

pub(crate) mod access;
pub mod activity;
pub mod activity_reads;
mod authorize;
pub(crate) mod contract;
pub mod device_keys;
pub mod inventory;
pub(crate) mod inventory_checkin;
pub mod operations;
pub mod operator;
pub mod operator_audit;
pub mod overview;
mod paging;
pub mod policy;
pub(crate) mod quota;
pub mod response;
pub mod saved_views;
pub mod support_access;
#[cfg(test)]
mod support_access_store_tests;
#[cfg(test)]
mod support_access_tests;
pub mod surfaces;
pub mod tenancy;
pub mod verdict;

use std::future::Future;
use std::pin::Pin;

use axum::RequestExt as _;
use axum::body::{Body, to_bytes};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, Request, Uri};
use axum::response::Response;
use buffa::{Message, MessageName};
use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_proto::common::{
    AuditClass, ErrorClass, IdempotencyLevel, MethodDescriptor, RevisionMeta, find_method,
};

use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT};
use crate::connect_codec::{
    decode_connect_prost_request, decode_connect_request, encode_connect_prost_response,
    encode_connect_response, extract_request_id, negotiate_encoding,
};
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, CODE_API_INTERNAL, ConnectCode, WireEncoding,
    apply_common_headers, encode_connect_error,
};
use crate::store::AppState;
use crate::store::access_audit::AccessChannel;

use authorize::authorize_descriptor;
pub(crate) use authorize::permission_denied_err;
use contract::Replay;
pub use contract::RpcContract;
pub use paging::{
    CollectionPageSpec, PageBinding, PageParams, page_collection_at, page_collection_bound,
    page_collection_ctx, revision_for_ctx,
};
pub(crate) use paging::{check_filter_privacy, privacy_page_binding};

pub(crate) const PUBLIC_HEALTH_PRINCIPAL_ID: &str = "public-health";
const PUBLIC_HEALTH_PATH: &str = "/grdr.api.overview.v1alpha1.OverviewService/GetHealth";
/// Every service in the operator proto package is served on the operator plane only (`D-70`).
const OPERATOR_PACKAGE_PREFIX: &str = "grdr.operator.";
pub(crate) const CODE_PERMISSION_DENIED: &str = "GRDR-AUTH-0403";

/// One call past authorisation and its quota.
struct Call {
    desc: &'static MethodDescriptor,
    auth: AuthContext,
    rpc_contract: RpcContract,
    request_id: String,
    encoding: WireEncoding,
}

/// A decoded call past its replay lookup.
struct Execution {
    call: Call,
    state: AppState,
    parts: Parts,
    enc: WireEncoding,
    replay: Replay,
}

/// Post-audit work run only after the handler's `AuditClass::SensitiveRead` entry is persisted.
pub(crate) type AuditCommitHook = Pin<Box<dyn Future<Output = Result<(), ApiError>> + Send>>;

/// Handler output with optional customer-organisation attribution and post-audit commit work for
/// grant-scoped operator reads (`AuditClass::SensitiveRead`).
pub(crate) struct AuditedResponse<Resp> {
    pub(crate) response: Resp,
    pub(crate) revision: Option<RevisionMeta>,
    pub(crate) accessed_organisation: Option<String>,
    pub(crate) on_audited: Option<AuditCommitHook>,
}

pub async fn run_rpc<Req, Resp, F, Fut>(
    method_path: &'static str,
    state: AppState,
    request: Request<Body>,
    handler: F,
) -> Response
where
    Req: Message + MessageName + DeserializeOwned + Serialize + Default + Send + 'static,
    Resp: Message + Serialize + Default + Send + 'static,
    F: FnOnce(AppState, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(Resp, Option<RevisionMeta>), ApiError>> + Send + 'static,
{
    run_rpc_ctx(method_path, state, request, |state, _auth, req| {
        handler(state, req)
    })
    .await
}

/// Runs one Connect RPC through its method descriptor's contract: realm, scope and confirmation,
/// the rate-class quota, the listener's body limit, then for a mutation `If-Match`, dry run and
/// `Idempotency-Key` replay, and for a sensitive read its `audit.access` record.
pub async fn run_rpc_ctx<Req, Resp, F, Fut>(
    method_path: &'static str,
    state: AppState,
    request: Request<Body>,
    handler: F,
) -> Response
where
    Req: Message + MessageName + DeserializeOwned + Serialize + Default + Send + 'static,
    Resp: Message + Serialize + Default + Send + 'static,
    F: FnOnce(AppState, AuthContext, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(Resp, Option<RevisionMeta>), ApiError>> + Send + 'static,
{
    run_rpc_scoped(method_path, state, request, |state, auth, req| async move {
        let (response, revision) = handler(state, auth, req).await?;
        Ok(AuditedResponse {
            response,
            revision,
            accessed_organisation: None,
            on_audited: None,
        })
    })
    .await
}

/// Runs one Connect RPC like `run_rpc_ctx` while allowing a handler to override the audited
/// customer organisation and defer read-side state commits until access auditing succeeds.
pub(crate) async fn run_rpc_scoped<Req, Resp, F, Fut>(
    method_path: &'static str,
    state: AppState,
    request: Request<Body>,
    handler: F,
) -> Response
where
    Req: Message + MessageName + DeserializeOwned + Serialize + Default + Send + 'static,
    Resp: Message + Serialize + Default + Send + 'static,
    F: FnOnce(AppState, AuthContext, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<AuditedResponse<Resp>, ApiError>> + Send + 'static,
{
    let (parts, body, request_id, encoding) = match parse_rpc_request(request) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };

    let Some(desc) = find_method(method_path) else {
        return encode_connect_error(
            encoding,
            &request_id,
            &ApiError::new(ApiErrorInner {
                code: ConnectCode::Unimplemented,
                grdr_code: CODE_API_INTERNAL.into(),
                reason: "METHOD_UNIMPLEMENTED".into(),
                class: ErrorClass::Internal,
                message: format!("Unknown RPC method {method_path}"),
                fix: "Check generated service path.".into(),
                metadata: std::collections::BTreeMap::new(),
            }),
        );
    };
    serve_descriptor_parts(
        desc,
        state,
        parts,
        body,
        request_id,
        encoding,
        |state, auth, req: BuffaMsg<Req>| async move {
            let audited = handler(state, auth, req.0).await?;
            Ok(AuditedResponse {
                response: BuffaMsg(audited.response),
                revision: audited.revision,
                accessed_organisation: audited.accessed_organisation,
                on_audited: audited.on_audited,
            })
        },
    )
    .await
}

/// Transitional `#938` entrypoint for canonical `prost::Message` fleet RPCs (`ReportUpdate`,
/// `PendingCommands`) while sharing the Connect replay, quota, and audit pipeline.
pub(crate) async fn run_rpc_descriptor_prost<Req, Resp, F, Fut>(
    desc: &'static MethodDescriptor,
    state: AppState,
    request: Request<Body>,
    handler: F,
) -> Response
where
    Req: prost::Message + DeserializeOwned + Serialize + Default + Send + 'static,
    Resp: prost::Message + Serialize + Default + Send + 'static,
    F: FnOnce(AppState, AuthContext, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(Resp, Option<RevisionMeta>), ApiError>> + Send + 'static,
{
    let (parts, body, request_id, encoding) = match parse_rpc_request(request) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };
    serve_descriptor_parts(
        desc,
        state,
        parts,
        body,
        request_id,
        encoding,
        |state, auth, req: ProstMsg<Req>| async move {
            let (response, revision) = handler(state, auth, req.0).await?;
            Ok(AuditedResponse {
                response: ProstMsg(response),
                revision,
                accessed_organisation: None,
                on_audited: None,
            })
        },
    )
    .await
}

trait WireRequest: Sized + Send + 'static {
    fn decode_connect(
        desc: &MethodDescriptor,
        http_method: &Method,
        headers: &HeaderMap,
        uri: &Uri,
        body: &axum::body::Bytes,
    ) -> Result<(WireEncoding, Self), ApiError>;

    fn encode_proto(&self) -> Vec<u8>;

    fn audit_json(&self) -> serde_json::Value;
}

trait WireResponse: Sized + Send + 'static {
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

struct BuffaMsg<T>(T);

struct ProstMsg<T>(T);

impl<T> WireRequest for BuffaMsg<T>
where
    T: Message + MessageName + DeserializeOwned + Serialize + Default + Send + 'static,
{
    fn decode_connect(
        desc: &MethodDescriptor,
        http_method: &Method,
        headers: &HeaderMap,
        uri: &Uri,
        body: &axum::body::Bytes,
    ) -> Result<(WireEncoding, Self), ApiError> {
        decode_connect_request::<T>(desc, http_method, headers, uri, body)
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
    T: prost::Message + DeserializeOwned + Serialize + Default + Send + 'static,
{
    fn decode_connect(
        desc: &MethodDescriptor,
        http_method: &Method,
        headers: &HeaderMap,
        uri: &Uri,
        body: &axum::body::Bytes,
    ) -> Result<(WireEncoding, Self), ApiError> {
        decode_connect_prost_request::<T>(desc, http_method, headers, uri, body)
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

async fn serve_descriptor_parts<Req, Resp, F, Fut>(
    desc: &'static MethodDescriptor,
    state: AppState,
    parts: Parts,
    body: Body,
    request_id: String,
    encoding: WireEncoding,
    handler: F,
) -> Response
where
    Req: WireRequest,
    Resp: WireResponse,
    F: FnOnce(AppState, AuthContext, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<AuditedResponse<Resp>, ApiError>> + Send + 'static,
{
    let method_path = desc.path;

    let auth = if method_path == PUBLIC_HEALTH_PATH {
        AuthContext {
            principal_id: PUBLIC_HEALTH_PRINCIPAL_ID.into(),
            tenant_id: DEFAULT_TENANT.into(),
            plane: AuthPlane::Console,
            scopes: vec!["overview:read".into()],
            confirmation: ConfirmAssertion::None,
        }
    } else if let Some(ctx) = parts.extensions.get::<AuthContext>().cloned() {
        ctx
    } else if desc.scope == "policy:write" {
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

    if desc.scope == "policy:write" && auth.principal_id.trim().is_empty() {
        return encode_connect_error(
            encoding,
            &request_id,
            &crate::store::policy_ops::policy_subject_required().into(),
        );
    }

    if let Err(err) = authorize_descriptor(desc, &auth) {
        return encode_connect_error(encoding, &request_id, &err);
    }

    let Some(rpc_contract) = parts.extensions.get::<RpcContract>().cloned() else {
        return encode_connect_error(encoding, &request_id, &contract::contract_missing());
    };
    let quota = match rpc_contract.admit(&state.limits, desc, &auth).await {
        Ok(quota) => quota,
        Err(refused) => {
            let response =
                encode_connect_error(encoding, &request_id, &contract::rate_limited(&refused));
            return contract::with_quota(response, Some(&refused), &state.limits);
        }
    };

    let limits = state.limits.clone();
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
    async fn serve<Req, Resp, F, Fut>(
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
        let fail = |err: &ApiError| encode_connect_error(self.encoding, &self.request_id, err);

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

        let (enc, req_msg) =
            match Req::decode_connect(self.desc, &parts.method, &parts.headers, &parts.uri, &bytes)
            {
                Ok(pair) => pair,
                Err(err) => return fail(&err),
            };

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
                    &req_msg.encode_proto(),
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
    async fn execute<Req, Resp, F, Fut>(
        &self,
        state: &AppState,
        parts: &Parts,
        req_msg: Req,
        handler: F,
    ) -> Result<(Resp, Option<RevisionMeta>), ApiError>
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
                    .write_gate
                    .lock(&self.auth.tenant_id, collection)
                    .await,
            ),
            None => None,
        };
        if mutation && !operator_plane {
            contract::check_if_match(state, desc, &self.auth, &parts.headers)?;
        }
        let audited_request =
            (desc.audit == AuditClass::SensitiveRead).then(|| req_msg.audit_json());
        let done = handler(state.clone(), self.auth.clone(), req_msg).await?;
        if let Some(collection) = writes
            && let Err(err) = state.advance_write_revision(&self.auth.tenant_id, collection)
        {
            tracing::error!(code = %err.code, method = desc.method, "write revision not advanced");
        }
        let audit_entry = if let Some(request) = audited_request {
            let response = done.response.audit_json();
            let organisation = done
                .accessed_organisation
                .as_deref()
                .unwrap_or(&self.auth.tenant_id);
            Some(access::record_sensitive_read_for(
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
            )?)
        } else {
            None
        };
        if let Some(on_audited) = done.on_audited
            && let Err(err) = on_audited.await
        {
            if let Some(entry) = audit_entry {
                access::rollback_sensitive_read(state, entry);
            }
            return Err(err);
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
        } = self;
        let outcome = call.execute(&state, &parts, req_msg, handler).await;
        let server_failed = outcome.as_ref().is_err_and(ApiError::is_server_fault);
        let response = match outcome {
            Ok((resp_msg, rev)) => resp_msg.encode_connect(
                enc,
                &parts.method,
                &parts.headers,
                &call.request_id,
                rev.as_ref().map(|r| r.etag.as_str()),
            ),
            Err(err) => encode_connect_error(enc, &call.request_id, &err),
        };
        match replay {
            Replay::Record { composite, request } => {
                call.rpc_contract
                    .finish_replay(
                        &state.limits,
                        &call.auth,
                        &composite,
                        &request,
                        server_failed,
                        response,
                    )
                    .await
            }
            Replay::Untracked | Replay::Stored(_) => response,
        }
    }
}
