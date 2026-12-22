// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `ServiceAccountService`: automation an organisation gives roles and a bearer token. The
//! account is its own role binding, so changing its roles changes what its token may do.

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use grdr_proto::api::tenancy::{
    CreateServiceAccountRequest, CreateServiceAccountResponse, DeleteServiceAccountRequest,
    DeleteServiceAccountResponse, ListServiceAccountsRequest, ListServiceAccountsResponse,
    RotateServiceAccountTokenRequest, RotateServiceAccountTokenResponse, ServiceAccount,
    UpdateServiceAccountRequest, UpdateServiceAccountResponse,
};

use crate::access::service_accounts::{self, AccountDraft};
use crate::rpc::run_rpc_ctx;
use crate::store::AppState;
use crate::store::kv::Versioned;

fn to_proto(account: Versioned<service_accounts::ServiceAccount>) -> ServiceAccount {
    let Versioned { version, value } = account;
    ServiceAccount {
        id: value.id,
        name: value.name,
        roles: value.roles,
        version,
        token_preview: value.token_preview,
        token_expires_at: value.expires_at.to_string(),
        created_by: value.created_by,
        created_at: value.created_at.to_string(),
        ..Default::default()
    }
}

pub async fn list_service_accounts(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.ServiceAccountService/ListServiceAccounts",
        state,
        request,
        |state, auth, _req: ListServiceAccountsRequest| async move {
            let accounts = service_accounts::list(&state.kv, &auth.tenant_id)?
                .into_iter()
                .map(to_proto)
                .collect();
            Ok((
                ListServiceAccountsResponse {
                    accounts,
                    revision: None.into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn create_service_account(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.ServiceAccountService/CreateServiceAccount",
        state,
        request,
        |state, auth, req: CreateServiceAccountRequest| async move {
            let draft = AccountDraft {
                name: req.name,
                roles: req.roles,
                ttl_days: req.token_ttl_days,
            };
            let mut issued = service_accounts::create(&state, &auth, draft).await?;
            let plaintext_token = std::mem::take(&mut *issued.token);
            Ok((
                CreateServiceAccountResponse {
                    account: Some(to_proto(issued.account)).into(),
                    plaintext_token,
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn update_service_account(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.ServiceAccountService/UpdateServiceAccount",
        state,
        request,
        |state, auth, req: UpdateServiceAccountRequest| async move {
            let account = service_accounts::update(
                &state,
                &auth,
                &req.id,
                &req.name,
                &req.roles,
                req.version,
            )
            .await?;
            Ok((
                UpdateServiceAccountResponse {
                    account: Some(to_proto(account)).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn rotate_service_account_token(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.ServiceAccountService/RotateServiceAccountToken",
        state,
        request,
        |state, auth, req: RotateServiceAccountTokenRequest| async move {
            let mut issued = service_accounts::rotate_token(
                &state,
                &auth,
                &req.id,
                req.token_ttl_days,
                req.version,
            )
            .await?;
            let plaintext_token = std::mem::take(&mut *issued.token);
            Ok((
                RotateServiceAccountTokenResponse {
                    account: Some(to_proto(issued.account)).into(),
                    plaintext_token,
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn delete_service_account(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.ServiceAccountService/DeleteServiceAccount",
        state,
        request,
        |state, auth, req: DeleteServiceAccountRequest| async move {
            service_accounts::delete(&state, &auth, &req.id).await?;
            Ok((DeleteServiceAccountResponse::default(), None))
        },
    )
    .await
}
