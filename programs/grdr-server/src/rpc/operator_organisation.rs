// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use grdr_model::CodedError;
use grdr_ports::{CODE_TENANT_INVALID_ID, OrgId};
use grdr_proto::api::operator_organisation::{
    CREATE, CreateOrganisationRequest, CreateOrganisationResponse, DELETE,
    DeleteOrganisationRequest, DeleteOrganisationResponse, GET, GetOrganisationRequest,
    GetOrganisationResponse, LIST, ListOrganisationsRequest, ListOrganisationsResponse,
    OrganisationRecord, SUSPEND, SuspendOrganisationRequest, SuspendOrganisationResponse,
};

use crate::connect_error::ApiError;
use crate::rpc::run_rpc_ctx;
use crate::store::OperatorPlaneState;
use crate::store::organisation::{Organisation, OrganisationState, OwnerOfRecord};

pub async fn create(State(state): State<OperatorPlaneState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        CREATE,
        state,
        request,
        |state, auth, req: CreateOrganisationRequest| async move {
            state.backend.require_multi_organisation()?;
            let owner = if req.provider_id.is_empty() {
                OwnerOfRecord::Customer
            } else {
                let provider = OrgId::new(req.provider_id)?;
                if !provider.as_str().starts_with("prv_") {
                    return Err(ApiError::invalid_argument(
                        CODE_TENANT_INVALID_ID,
                        "INVALID_PROVIDER_IDENTIFIER",
                        "The provider identifier must begin with prv_.",
                        "Use the provider's registered identifier.",
                    ));
                }
                OwnerOfRecord::Provider(provider.to_string())
            };
            let org = Organisation::new(&req.name, owner, auth.principal_id.clone())?;
            state.organisation_directory.create(&org)?;
            state.record_org_audit(
                "operator.organisation.created",
                &auth.principal_id,
                &org.id,
                format!("Created organisation {} ({})", org.id, org.name),
            )?;
            Ok((
                CreateOrganisationResponse {
                    organisation: Some(project(org)),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn get(State(state): State<OperatorPlaneState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        GET,
        state,
        request,
        |state, _auth, req: GetOrganisationRequest| async move {
            let org = OrgId::new(req.organisation_id)?;
            let record = state.organisation_directory.get(&org)?.ok_or_else(|| {
                CodedError::new(
                    grdr_model::error::CODE_NOT_FOUND,
                    "Organisation does not exist.",
                    "Check the organisation identifier.",
                )
            })?;
            Ok((
                GetOrganisationResponse {
                    organisation: Some(project(record)),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn list(State(state): State<OperatorPlaneState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        LIST,
        state,
        request,
        |state, _auth, _req: ListOrganisationsRequest| async move {
            let organisations = state
                .organisation_directory
                .list()?
                .into_iter()
                .map(project)
                .collect();
            Ok((ListOrganisationsResponse { organisations }, None))
        },
    )
    .await
}

pub async fn suspend(State(state): State<OperatorPlaneState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        SUSPEND,
        state,
        request,
        |state, auth, req: SuspendOrganisationRequest| async move {
            let org = OrgId::new(req.organisation_id)?;
            let record = state.organisation_directory.transition(
                &org,
                OrganisationState::Suspended,
                &auth.principal_id,
            )?;
            state.record_org_audit(
                "operator.organisation.suspended",
                &auth.principal_id,
                &org,
                format!("Suspended organisation {}", org),
            )?;
            Ok((
                SuspendOrganisationResponse {
                    organisation: Some(project(record)),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn delete(State(state): State<OperatorPlaneState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        DELETE,
        state,
        request,
        |state, auth, req: DeleteOrganisationRequest| async move {
            let record = state
                .delete_organisation(&req.organisation_id, &auth.principal_id)
                .await?;
            Ok((
                DeleteOrganisationResponse {
                    organisation: Some(project(record)),
                },
                None,
            ))
        },
    )
    .await
}

fn project(org: Organisation) -> OrganisationRecord {
    OrganisationRecord {
        organisation_id: org.id.to_string(),
        name: org.name,
        state: org.state as i32,
        owner_of_record: match org.owner {
            OwnerOfRecord::Customer => "customer".into(),
            OwnerOfRecord::Provider(provider) => provider,
        },
        created_by: org.created_by,
        created_at: org.created_at.to_string(),
    }
}
