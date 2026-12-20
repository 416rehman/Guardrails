// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::middleware;
use axum::response::Response;
use axum::routing::{get, post};
use jiff::Timestamp;

use grdr_model::proto_conv::{
    key_to_proto, proto_to_key, proto_to_mode, proto_to_signed_org_intel_pack,
    signed_org_intel_pack_to_proto,
};
use grdr_proto::api::policy::{
    DeleteOrgIntelPackRequest, DeleteOrgIntelPackResponse, ListOrgIntelPacksRequest,
    ListOrgIntelPacksResponse, RegisterOrgIntelKeyRequest, RegisterOrgIntelKeyResponse,
    UpsertOrgIntelPackRequest, UpsertOrgIntelPackResponse,
};
use grdr_proto::common::CollectionKind;

use crate::connect_error::{ApiError, CODE_API_BAD_REQUEST};
use crate::routes::gitops;
use crate::rpc::{policy, revision_for_ctx, run_rpc_ctx};
use crate::store::AppState;
use crate::store::org_intel_ops::UpsertOrgIntelPackInput;

pub(crate) fn policy_routes() -> Router<AppState> {
    let lock = middleware::from_fn(gitops::enforce_gitops_lock_middleware);
    Router::new()
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/ListPacks",
            get(policy::list_packs).post(policy::list_packs),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/CreateRule",
            post(policy::create_rule).route_layer(lock.clone()),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/UpdateRule",
            post(policy::update_rule).route_layer(lock.clone()),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/DeleteRule",
            post(policy::delete_rule).route_layer(lock.clone()),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/UpdateRuleMode",
            post(policy::update_rule_mode).route_layer(lock.clone()),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/ReplayRule",
            get(policy::replay_rule).post(policy::replay_rule),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/ListBrowserPolicies",
            get(policy::list_browser_policies).post(policy::list_browser_policies),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/UpdateBrowserPolicy",
            post(policy::update_browser_policy).route_layer(lock.clone()),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/ListOrgIntelPacks",
            get(list_org_intel_packs).post(list_org_intel_packs),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/UpsertOrgIntelPack",
            post(upsert_org_intel_pack).route_layer(lock.clone()),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/DeleteOrgIntelPack",
            post(delete_org_intel_pack).route_layer(lock.clone()),
        )
        .route(
            "/grdr.api.policy.v1alpha1.PolicyService/RegisterOrgIntelKey",
            post(register_org_intel_key).route_layer(lock),
        )
}

pub async fn list_org_intel_packs(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.policy.v1alpha1.PolicyService/ListOrgIntelPacks",
        state,
        request,
        |state, auth, _req: ListOrgIntelPacksRequest| async move {
            let rev = revision_for_ctx(&state, &auth, CollectionKind::Packs, "org_intel_packs");
            let packs = state
                .list_org_intel_packs(&auth.tenant_id)
                .await?
                .iter()
                .map(signed_org_intel_pack_to_proto)
                .collect();
            Ok((
                ListOrgIntelPacksResponse {
                    packs,
                    revision: Some(rev.clone()).into(),
                    ..Default::default()
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn upsert_org_intel_pack(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.policy.v1alpha1.PolicyService/UpsertOrgIntelPack",
        state,
        request,
        |state, auth, req: UpsertOrgIntelPackRequest| async move {
            let input = parse_upsert_input(req)?;
            let now = Timestamp::now();
            let saved = state
                .upsert_org_intel_pack(&auth.tenant_id, &auth.principal_id, input, now)
                .await?;
            state.bump_revision(CollectionKind::Packs);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                UpsertOrgIntelPackResponse {
                    pack: Some(signed_org_intel_pack_to_proto(&saved)).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn delete_org_intel_pack(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.policy.v1alpha1.PolicyService/DeleteOrgIntelPack",
        state,
        request,
        |state, auth, req: DeleteOrgIntelPackRequest| async move {
            state
                .delete_org_intel_pack(&auth.tenant_id, &auth.principal_id, &req.id)
                .await?;
            state.bump_revision(CollectionKind::Packs);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                DeleteOrgIntelPackResponse {
                    id: req.id,
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn register_org_intel_key(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.policy.v1alpha1.PolicyService/RegisterOrgIntelKey",
        state,
        request,
        |state, auth, req: RegisterOrgIntelKeyRequest| async move {
            let pb_key = req.key.into_option().ok_or_else(|| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "MISSING_KEY",
                    "Trusted key payload is required.",
                    "Provide a TrustedKeyInfo message.",
                )
            })?;
            let key = proto_to_key(pb_key).map_err(|msg| {
                ApiError::invalid_argument(
                    CODE_API_BAD_REQUEST,
                    "INVALID_KEY",
                    msg,
                    "Supply a valid key_id, base64 key, and org-intel purpose.",
                )
            })?;
            let saved = state
                .register_org_intel_key(&auth.tenant_id, &auth.principal_id, key)
                .await?;
            state.bump_revision(CollectionKind::Packs);
            state.bump_revision(CollectionKind::AuditEvents);
            Ok((
                RegisterOrgIntelKeyResponse {
                    key: Some(key_to_proto(&saved)).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

fn parse_upsert_input(req: UpsertOrgIntelPackRequest) -> Result<UpsertOrgIntelPackInput, ApiError> {
    if let Some(pb_signed) = req.signed_pack.into_option() {
        if !req.id.is_empty() || !req.pack.is_empty() || !req.expires_at.is_empty() {
            return Err(ApiError::invalid_argument(
                CODE_API_BAD_REQUEST,
                "AMBIGUOUS_ORG_INTEL_UPSERT",
                "Supply either signed_pack or draft fields, not both.",
                "Omit top-level draft fields when uploading a pre-signed envelope.",
            ));
        }
        let signed = proto_to_signed_org_intel_pack(pb_signed).map_err(|msg| {
            ApiError::invalid_argument(
                CODE_API_BAD_REQUEST,
                "INVALID_SIGNED_PACK",
                msg,
                "Check signed_pack fields and timestamps.",
            )
        })?;
        return Ok(UpsertOrgIntelPackInput::Signed(signed));
    }

    let mode = proto_to_mode(req.mode).ok_or_else(|| {
        ApiError::invalid_argument(
            CODE_API_BAD_REQUEST,
            "INVALID_MODE",
            "Missing or invalid enforcement mode.",
            "Supply Watch or Ask for deployment-signed packs.",
        )
    })?;
    let expires_at = req.expires_at.parse::<Timestamp>().map_err(|_| {
        ApiError::invalid_argument(
            CODE_API_BAD_REQUEST,
            "INVALID_EXPIRES_AT",
            "Missing or invalid RFC3339 expires_at timestamp.",
            "Provide an RFC3339 timestamp such as 2027-01-01T00:00:00Z.",
        )
    })?;
    Ok(UpsertOrgIntelPackInput::Draft {
        id: req.id,
        version: req.version,
        expires_at,
        mode,
        pack: req.pack,
    })
}
