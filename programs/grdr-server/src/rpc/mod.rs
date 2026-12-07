// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

pub(crate) mod access;
pub mod activity;
mod authorize;
pub(crate) mod contract;
pub mod device_keys;
pub mod inventory;
pub(crate) mod inventory_checkin;
pub mod operations;
pub mod operator;
pub mod operator_audit;
pub mod operator_organisation;
pub mod overview;
pub mod policy;
pub(crate) mod quota;
pub mod response;
pub mod surfaces;
pub mod tenancy;
pub mod verdict;

use std::future::Future;
use std::sync::Arc;

use axum::RequestExt as _;
use axum::body::{Body, to_bytes};
use axum::http::Request;
use axum::http::request::Parts;
use axum::response::Response;
use jiff::Timestamp;
use prost::Message;
use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_proto::common::{
    AuditClass, CollectionKind, ErrorClass, IdempotencyLevel, MethodDescriptor, RevisionMeta,
    find_method,
};
use grdr_schema::limits::LimitsConfig;

use crate::aip::filter::FilterFieldSpec;
use crate::aip::pagination::{
    KeysetItem, OrderSpec, PageBounds, PageContext, PagedSlice, paginate_keyset,
};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion};
use crate::connect_codec::{
    decode_connect_request, encode_connect_response, extract_request_id, negotiate_encoding,
};
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, CODE_API_INTERNAL, ConnectCode, WireEncoding,
    apply_common_headers, encode_connect_error,
};
use crate::store::AppState;
use crate::store::access_audit::AccessChannel;

use authorize::authorize_descriptor;
use contract::Replay;
pub use contract::RpcContract;

pub(crate) const PUBLIC_HEALTH_PRINCIPAL_ID: &str = "public-health";
const PUBLIC_HEALTH_PATH: &str = "/grdr.api.overview.v1alpha1.OverviewService/GetHealth";
/// Every service in the operator proto package is served on the operator plane only (`D-70`).
const OPERATOR_PACKAGE_PREFIX: &str = "grdr.operator.";
pub(crate) const CODE_PERMISSION_DENIED: &str = "GRDR-AUTH-0403";

pub struct PageParams<'a> {
    pub page_size: u32,
    pub page_token: &'a str,
    pub filter: &'a str,
    pub order_by: &'a str,
}

pub struct CollectionPageSpec {
    pub collection: CollectionKind,
    pub method: &'static str,
    pub allowed_filters: &'static [FilterFieldSpec],
    pub allowed_sort: &'static [&'static str],
    pub default_order: OrderSpec,
}

pub(crate) trait RpcState {
    fn organisation(&self) -> Option<&grdr_ports::OrgId>;
    fn limits(&self) -> &Arc<LimitsConfig>;
    fn app_state(&self) -> Option<&AppState>;
    fn record_access(
        &self,
        read: crate::store::access_audit::AccessRead<'_>,
    ) -> Result<(), grdr_model::CodedError>;
}

impl RpcState for AppState {
    fn organisation(&self) -> Option<&grdr_ports::OrgId> {
        Some(self.org_id())
    }

    fn limits(&self) -> &Arc<LimitsConfig> {
        &self.limits
    }

    fn app_state(&self) -> Option<&AppState> {
        Some(self)
    }

    fn record_access(
        &self,
        read: crate::store::access_audit::AccessRead<'_>,
    ) -> Result<(), grdr_model::CodedError> {
        AppState::record_access(self, read)
    }
}

impl RpcState for Arc<crate::store::organisation::OrganisationDirectory> {
    fn organisation(&self) -> Option<&grdr_ports::OrgId> {
        None
    }

    fn limits(&self) -> &Arc<LimitsConfig> {
        unreachable!("OrganisationDirectory is not used directly as RPC state")
    }

    fn app_state(&self) -> Option<&AppState> {
        None
    }

    fn record_access(
        &self,
        _read: crate::store::access_audit::AccessRead<'_>,
    ) -> Result<(), grdr_model::CodedError> {
        Ok(())
    }
}

/// Runs one Connect RPC through its method descriptor's contract: realm, scope and confirmation,
/// the rate-class quota, the listener's body limit, then for a mutation `If-Match`, dry run and
/// `Idempotency-Key` replay, and for a sensitive read its `audit.access` record.
pub async fn run_rpc_ctx<S, Req, Resp, F, Fut>(
    method_path: &'static str,
    state: S,
    request: Request<Body>,
    handler: F,
) -> Response
where
    S: RpcState + Clone + Send + Sync + 'static,
    Req: Message + DeserializeOwned + Serialize + Default + Send + 'static,
    Resp: Message + Serialize + Default + Send + 'static,
    F: FnOnce(S, AuthContext, Req) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(Resp, Option<RevisionMeta>), ApiError>> + Send + 'static,
{
    let (parts, body) = request.with_limited_body().into_parts();
    let request_id = extract_request_id(&parts.headers);
    let encoding = match negotiate_encoding(&parts.method, &parts.headers, &parts.uri) {
        Ok(enc) => enc,
        Err(err) => return encode_connect_error(WireEncoding::Json, &request_id, &err),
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

    let auth = if method_path == PUBLIC_HEALTH_PATH {
        AuthContext {
            principal_id: PUBLIC_HEALTH_PRINCIPAL_ID.into(),
            tenant_id: String::new(),
            plane: AuthPlane::Console,
            scopes: vec!["overview:read".into()],
            confirmation: ConfirmAssertion::None,
        }
    } else if let Some(ctx) = parts.extensions.get::<AuthContext>().cloned() {
        ctx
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

    if method_path != PUBLIC_HEALTH_PATH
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

    if let Err(err) = authorize_descriptor(desc, &auth) {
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
        Req: Message + DeserializeOwned + Serialize + Default + Send + 'static,
        Resp: Message + Serialize + Default + Send + 'static,
        F: FnOnce(S, AuthContext, Req) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(Resp, Option<RevisionMeta>), ApiError>> + Send + 'static,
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
                    &req_msg.encode_to_vec(),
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
    async fn execute<S, Req, Resp, F, Fut>(
        &self,
        state: &S,
        parts: &Parts,
        req_msg: Req,
        handler: F,
    ) -> Result<(Resp, Option<RevisionMeta>), ApiError>
    where
        S: RpcState + Clone,
        Req: Message + Serialize,
        Resp: Message + Serialize,
        F: FnOnce(S, AuthContext, Req) -> Fut,
        Fut: Future<Output = Result<(Resp, Option<RevisionMeta>), ApiError>>,
    {
        let desc = self.desc;
        let mutation = desc.idempotency != IdempotencyLevel::NoSideEffects;
        let operator_plane = self.auth.plane == AuthPlane::Operator;
        let writes = (mutation && !operator_plane)
            .then_some(desc.collection)
            .flatten();
        let app = state.app_state();
        let _write_lock = match (writes, app) {
            (Some(collection), Some(app)) => {
                Some(app.write_gate.lock(&self.auth.tenant_id, collection).await)
            }
            _ => None,
        };
        if mutation
            && !operator_plane
            && let Some(app) = app
        {
            contract::check_if_match(app, desc, &self.auth, &parts.headers)?;
        }
        let audited_request = (desc.audit == AuditClass::SensitiveRead)
            .then(|| serde_json::to_value(&req_msg).unwrap_or(serde_json::Value::Null));
        let done = handler(state.clone(), self.auth.clone(), req_msg).await?;
        if let (Some(collection), Some(app)) = (writes, app)
            && let Err(err) = app.advance_write_revision(&self.auth.tenant_id, collection)
        {
            tracing::error!(code = %err.code, method = desc.method, "write revision not advanced");
        }
        if let Some(request) = audited_request {
            let response = serde_json::to_value(&done.0).unwrap_or(serde_json::Value::Null);
            access::record_sensitive_read(
                state,
                desc,
                &self.auth,
                Some(&self.request_id),
                AccessChannel::Api,
                &request,
                &response,
            )?;
        }
        Ok(done)
    }
}

impl<S: RpcState + Clone> Execution<S> {
    async fn run<Req, Resp, F, Fut>(self, req_msg: Req, handler: F) -> Response
    where
        Req: Message + Serialize,
        Resp: Message + Serialize,
        F: FnOnce(S, AuthContext, Req) -> Fut,
        Fut: Future<Output = Result<(Resp, Option<RevisionMeta>), ApiError>>,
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
            Ok((resp_msg, rev)) => encode_connect_response(
                enc,
                &parts.method,
                &parts.headers,
                &call.request_id,
                rev.as_ref().map(|r| r.etag.as_str()),
                &resp_msg,
            ),
            Err(err) => encode_connect_error(enc, &call.request_id, &err),
        };
        match replay {
            Replay::Record { composite, request } => {
                call.rpc_contract
                    .finish_replay(
                        state.limits(),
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

pub(crate) fn scoped_resource_error(error: grdr_model::CodedError) -> ApiError {
    if error.code == grdr_model::error::CODE_NOT_FOUND {
        return permission_denied_err(
            "The resource is unavailable in this organisation.",
            "Use a resource identifier from the authenticated organisation.",
        );
    }
    ApiError::from_coded(error)
}

pub(crate) fn permission_denied_err(message: &str, fix: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::PermissionDenied,
        grdr_code: CODE_PERMISSION_DENIED.into(),
        reason: "PERMISSION_DENIED".into(),
        class: ErrorClass::Permission,
        message: message.into(),
        fix: fix.into(),
        metadata: std::collections::BTreeMap::new(),
    })
}
pub fn page_collection_ctx<T: KeysetItem + Clone>(
    state: &AppState,
    auth: &AuthContext,
    items: Vec<T>,
    params: PageParams<'_>,
    spec: CollectionPageSpec,
) -> Result<(PagedSlice<T>, RevisionMeta), ApiError> {
    let hwm = state.revisions.current(spec.collection);
    let digest_seed = format!(
        "ps={}&pt={}&f={}&o={}",
        params.page_size, params.page_token, params.filter, params.order_by
    );
    let collection = spec.collection;
    let paged = page_collection_at(state, auth, hwm, items, params, spec)?;
    let rev = revision_for_ctx(state, auth, collection, &digest_seed);
    Ok((paged, rev))
}

/// Pages a collection whose revision the caller keeps itself, at high-water mark `hwm`.
pub fn page_collection_at<T: KeysetItem + Clone>(
    state: &AppState,
    auth: &AuthContext,
    hwm: u64,
    items: Vec<T>,
    params: PageParams<'_>,
    spec: CollectionPageSpec,
) -> Result<PagedSlice<T>, ApiError> {
    let ctx = PageContext {
        tenant: auth.tenant_id.as_str(),
        principal: auth.principal_id.as_str(),
        method: spec.method,
        page_size: params.page_size,
        page_bounds: PageBounds::from_limits(&state.limits.server.rest),
        page_token: params.page_token,
        filter: params.filter,
        order_by: params.order_by,
        hwm,
        now: Timestamp::now(),
    };
    Ok(paginate_keyset(
        items,
        &ctx,
        &state.page_key,
        spec.allowed_filters,
        spec.allowed_sort,
        spec.default_order,
    )?)
}

pub fn revision_for_ctx(
    state: &AppState,
    auth: &AuthContext,
    collection: CollectionKind,
    seed: &str,
) -> RevisionMeta {
    let write_revision = state
        .write_revision(&auth.tenant_id, collection)
        .unwrap_or_else(|err| {
            // Reading the revision as 0 keeps the etag safe: it can only match a collection
            // that was never written, so a failed read never lets a stale If-Match through.
            tracing::warn!(code = %err.code, "write revision unreadable; etag names revision 0");
            0
        });
    state
        .revisions
        .meta_for(collection, &auth.tenant_id, write_revision, seed)
}
