// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `IdentityProviderService`: the connections through which an organisation's directory signs in
//! to SCIM, each with a provisioning credential of its own.

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use grdr_proto::api::identity_provider::{
    CreateIdentityProviderRequest, CreateIdentityProviderResponse, DeleteIdentityProviderRequest,
    DeleteIdentityProviderResponse, IdentityProvider, ListIdentityProvidersRequest,
    ListIdentityProvidersResponse, RevokeIdentityProviderRequest, RevokeIdentityProviderResponse,
    RotateIdentityProviderCredentialRequest, RotateIdentityProviderCredentialResponse,
};
use jiff::Timestamp;

use crate::access::refusal;
use crate::connect_error::ApiError;
use crate::federation::idp_connection::{
    self as connections, ConnectionDraft, IdpConnection, IdpKind, IdpState,
};
use crate::federation::idp_credential;
use crate::rpc::run_rpc_ctx;
use crate::store::AppState;
use crate::store::kv::Versioned;

fn to_proto(
    state: &AppState,
    tenant: &str,
    connection: Versioned<IdpConnection>,
) -> IdentityProvider {
    let IdpConnection {
        id,
        name,
        kind,
        created_by,
        created_at,
        state: lifecycle,
    } = connection.value;
    let (preview, expires, previous_expires) = match &lifecycle {
        IdpState::Active { current, previous } => (
            current.preview.clone(),
            current.expires_at,
            previous.as_ref().map(|old| old.valid_until),
        ),
        IdpState::Revoked { .. } => (String::new(), None, None),
    };
    let time = |at: Option<Timestamp>| at.map(|t| t.to_string()).unwrap_or_default();
    IdentityProvider {
        last_used_at: time(idp_credential::last_used(&state.kv, tenant, &id)),
        id,
        name,
        kind: kind.label().to_owned(),
        state: lifecycle.label().to_owned(),
        credential_preview: preview,
        credential_expires_at: time(expires),
        previous_credential_expires_at: time(previous_expires),
        created_by,
        created_at: created_at.to_string(),
    }
}

fn scim_base_path() -> Result<String, ApiError> {
    grdr_schema::scim::scim_contract()
        .map(|contract| contract.protocol.base_path.clone())
        .map_err(|e| {
            refusal::internal(
                "SCIM_CONTRACT_UNAVAILABLE",
                e.to_string(),
                "Check the server log and restart.",
            )
        })
}

pub async fn list_identity_providers(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.IdentityProviderService/ListIdentityProviders",
        state,
        request,
        |state, auth, _req: ListIdentityProvidersRequest| async move {
            let providers = connections::list(&state.kv, &auth.tenant_id)?
                .into_iter()
                .map(|connection| to_proto(&state, &auth.tenant_id, connection))
                .collect();
            Ok((
                ListIdentityProvidersResponse {
                    providers,
                    revision: None,
                    scim_base_path: scim_base_path()?,
                },
                None,
            ))
        },
    )
    .await
}

pub async fn create_identity_provider(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.IdentityProviderService/CreateIdentityProvider",
        state,
        request,
        |state, auth, req: CreateIdentityProviderRequest| async move {
            let kind = IdpKind::parse(&req.kind).ok_or_else(|| {
                refusal::invalid(
                    "IDENTITY_PROVIDER_KIND_UNKNOWN",
                    format!(
                        "`{}` is not a kind of identity provider connection.",
                        req.kind
                    ),
                    "Use the kind `scim`.",
                )
            })?;
            let draft = ConnectionDraft {
                name: req.name,
                kind,
                ttl_days: req.credential_ttl_days,
            };
            let mut issued = connections::create(&state, &auth, draft).await?;
            let plaintext_credential = std::mem::take(&mut *issued.credential);
            Ok((
                CreateIdentityProviderResponse {
                    provider: Some(to_proto(&state, &auth.tenant_id, issued.connection)),
                    plaintext_credential,
                },
                None,
            ))
        },
    )
    .await
}

pub async fn rotate_identity_provider_credential(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.IdentityProviderService/RotateIdentityProviderCredential",
        state,
        request,
        |state, auth, req: RotateIdentityProviderCredentialRequest| async move {
            let mut issued =
                connections::rotate(&state, &auth, &req.id, req.credential_ttl_days).await?;
            let plaintext_credential = std::mem::take(&mut *issued.credential);
            Ok((
                RotateIdentityProviderCredentialResponse {
                    provider: Some(to_proto(&state, &auth.tenant_id, issued.connection)),
                    plaintext_credential,
                },
                None,
            ))
        },
    )
    .await
}

pub async fn revoke_identity_provider(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.IdentityProviderService/RevokeIdentityProvider",
        state,
        request,
        |state, auth, req: RevokeIdentityProviderRequest| async move {
            let connection = connections::revoke(&state, &auth, &req.id).await?;
            Ok((
                RevokeIdentityProviderResponse {
                    provider: Some(to_proto(&state, &auth.tenant_id, connection)),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn delete_identity_provider(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.IdentityProviderService/DeleteIdentityProvider",
        state,
        request,
        |state, auth, req: DeleteIdentityProviderRequest| async move {
            connections::delete(&state, &auth, &req.id).await?;
            Ok((DeleteIdentityProviderResponse {}, None))
        },
    )
    .await
}
