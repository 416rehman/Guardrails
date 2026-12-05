// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

pub mod activity;
pub(crate) mod contract;
pub mod device_keys;
pub mod inventory;
pub(crate) mod inventory_checkin;
pub mod operations;
pub mod operator;
pub mod overview;
pub mod policy;
pub mod response;
pub mod surfaces;
pub mod tenancy;
pub mod verdict;

use std::future::Future;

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
    AuditClass, CollectionKind, ConfirmClass, ErrorClass, IdempotencyLevel, MethodDescriptor,
    RevisionMeta, find_method,
};

use crate::aip::filter::FilterFieldSpec;
use crate::aip::pagination::{
    KeysetItem, OrderSpec, PageBounds, PageContext, PagedSlice, paginate_keyset,
};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT};
use crate::connect_codec::{
    decode_connect_request, encode_connect_response, extract_request_id, negotiate_encoding,
};
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, CODE_API_INTERNAL, ConnectCode, WireEncoding,
    apply_common_headers, encode_connect_error,
};
use crate::store::AppState;

use contract::Replay;
pub use contract::RpcContract;

pub(crate) const PUBLIC_HEALTH_PRINCIPAL_ID: &str = "public-health";
const PUBLIC_HEALTH_PATH: &str = "/grdr.api.overview.v1alpha1.OverviewService/GetHealth";
const OPERATOR_SVC: &str = "grdr.operator.v1alpha1.OperatorService";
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

pub async fn run_rpc<Req, Resp, F, Fut>(
    method_path: &'static str,
    state: AppState,
    request: Request<Body>,
    handler: F,
) -> Response
where
    Req: Message + DeserializeOwned + Serialize + Default,
    Resp: Message + Serialize + Default,
    F: FnOnce(AppState, Req) -> Fut,
    Fut: Future<Output = Result<(Resp, Option<RevisionMeta>), ApiError>>,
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
    Req: Message + DeserializeOwned + Serialize + Default,
    Resp: Message + Serialize + Default,
    F: FnOnce(AppState, AuthContext, Req) -> Fut,
    Fut: Future<Output = Result<(Resp, Option<RevisionMeta>), ApiError>>,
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
            tenant_id: DEFAULT_TENANT.into(),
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

/// One call past authorisation and its quota.
struct Call {
    desc: &'static MethodDescriptor,
    auth: AuthContext,
    rpc_contract: RpcContract,
    request_id: String,
    encoding: WireEncoding,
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
        Req: Message + DeserializeOwned + Serialize + Default,
        Resp: Message + Serialize + Default,
        F: FnOnce(AppState, AuthContext, Req) -> Fut,
        Fut: Future<Output = Result<(Resp, Option<RevisionMeta>), ApiError>>,
    {
        let Call {
            desc,
            auth,
            rpc_contract,
            request_id,
            encoding,
        } = self;
        let fail = |err: &ApiError| encode_connect_error(encoding, &request_id, err);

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
            desc,
            &parts.method,
            &parts.headers,
            &parts.uri,
            &bytes,
        ) {
            Ok(pair) => pair,
            Err(err) => return fail(&err),
        };

        let mut replay = Replay::Untracked;
        if desc.idempotency != IdempotencyLevel::NoSideEffects {
            if let Err(err) = contract::check_if_match(&state, desc, &parts.headers) {
                return fail(&err);
            }
            if contract::is_validate_only(&parts.headers) {
                return contract::mark_validate_only(encode_connect_response(
                    enc,
                    &parts.method,
                    &parts.headers,
                    &request_id,
                    None,
                    &Resp::default(),
                ));
            }
            replay = match rpc_contract
                .begin_replay(&auth, desc, &parts.headers, enc, &req_msg.encode_to_vec())
                .await
            {
                Ok(Replay::Stored(mut stored)) => {
                    apply_common_headers(stored.headers_mut(), &request_id, None);
                    return stored;
                }
                Ok(replay) => replay,
                Err(err) => return fail(&err),
            };
        }

        let audited_request = (desc.audit == AuditClass::SensitiveRead)
            .then(|| serde_json::to_value(&req_msg).unwrap_or(serde_json::Value::Null));
        let outcome = match handler(state.clone(), auth.clone(), req_msg).await {
            Ok(done) => match audited_request {
                Some(request) => contract::record_sensitive_read(&state, desc, &auth, &request)
                    .await
                    .map(|()| done),
                None => Ok(done),
            },
            Err(err) => Err(err),
        };
        let server_failed = outcome.as_ref().is_err_and(ApiError::is_server_fault);
        let response = match outcome {
            Ok((resp_msg, rev)) => encode_connect_response(
                enc,
                &parts.method,
                &parts.headers,
                &request_id,
                rev.as_ref().map(|r| r.etag.as_str()),
                &resp_msg,
            ),
            Err(err) => encode_connect_error(enc, &request_id, &err),
        };
        match replay {
            Replay::Record { composite, request } => {
                rpc_contract
                    .finish_replay(&auth, &composite, &request, server_failed, response)
                    .await
            }
            Replay::Untracked | Replay::Stored(_) => response,
        }
    }
}

fn authorize_descriptor(
    desc: &grdr_proto::common::MethodDescriptor,
    auth: &AuthContext,
) -> Result<(), ApiError> {
    if desc.service == OPERATOR_SVC && auth.plane != AuthPlane::Operator {
        return Err(permission_denied_err(
            "OperatorService requires the dedicated Operator Plane listener and realm (D-70).",
            "Send operator RPCs to --operator-bind with --operator-token.",
        ));
    }
    if auth.plane == AuthPlane::Operator && desc.service != OPERATOR_SVC {
        return Err(permission_denied_err(
            "Operator Plane cannot access tenant content or policy APIs (D-70).",
            "Administer tenant resources on the tenant Console listener.",
        ));
    }
    if (auth.plane == AuthPlane::Device) != crate::device_auth::device_scope(desc.path).is_some() {
        return Err(permission_denied_err(
            "This operation requires the credential of its own realm.",
            "Use a device credential for device requests and a Console credential for administration.",
        ));
    }
    if !auth.allows_scope(desc.scope) {
        return Err(permission_denied_err(
            &format!(
                "Missing required scope `{}` for {}.",
                desc.scope, desc.method
            ),
            "Authenticate with a principal carrying the required scope.",
        ));
    }
    if !matches!(desc.confirm, ConfirmClass::None | ConfirmClass::Unspecified)
        && !auth.confirmation.is_confirmed()
    {
        return Err(ApiError::new(ApiErrorInner {
            code: ConnectCode::FailedPrecondition,
            grdr_code: CODE_API_BAD_REQUEST.into(),
            reason: "CONFIRMATION_REQUIRED".into(),
            class: ErrorClass::Validation,
            message: format!(
                "Explicit confirmation intent required for {} ({:?}).",
                desc.method, desc.confirm
            ),
            fix: "Confirm the action explicitly via X-Grdr-Confirm before submitting.".into(),
            metadata: std::collections::BTreeMap::new(),
        }));
    }
    Ok(())
}

fn permission_denied_err(message: &str, fix: &str) -> ApiError {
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
    let tenant = auth.tenant_id.as_str();
    let ctx = PageContext {
        tenant,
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
    let paged = paginate_keyset(
        items,
        &ctx,
        &state.page_key,
        spec.allowed_filters,
        spec.allowed_sort,
        spec.default_order,
    )?;
    let digest_seed = format!(
        "ps={}&pt={}&f={}&o={}",
        params.page_size, params.page_token, params.filter, params.order_by
    );
    let rev = state
        .revisions
        .meta_for(spec.collection, tenant, &digest_seed);
    Ok((paged, rev))
}

pub fn revision_for_ctx(
    state: &AppState,
    auth: &AuthContext,
    collection: CollectionKind,
    seed: &str,
) -> RevisionMeta {
    state.revisions.meta_for(collection, &auth.tenant_id, seed)
}
