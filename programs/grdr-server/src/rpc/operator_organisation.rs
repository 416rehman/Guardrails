// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use grdr_model::CodedError;
use grdr_ports::{CODE_TENANT_INVALID_ID, OrgId};
use grdr_proto::api::operator_organisation::{
    CREATE, CreateOrganisationRequest, CreateOrganisationResponse, GET, GetOrganisationRequest,
    GetOrganisationResponse, LIST, ListOrganisationsRequest, ListOrganisationsResponse,
    OrganisationRecord, SUSPEND, SuspendOrganisationRequest, SuspendOrganisationResponse,
};

use crate::connect_error::ApiError;
use crate::rpc::run_rpc_ctx;
use crate::store::organisation::{
    Organisation, OrganisationDirectory, OrganisationState, OwnerOfRecord,
};

pub async fn create(
    State(directory): State<Arc<OrganisationDirectory>>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        CREATE,
        directory,
        request,
        |directory, auth, req: CreateOrganisationRequest| async move {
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
            let org = Organisation::new(&req.name, owner, auth.principal_id)?;
            directory.create(&org)?;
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

pub async fn get(
    State(directory): State<Arc<OrganisationDirectory>>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        GET,
        directory,
        request,
        |directory, _auth, req: GetOrganisationRequest| async move {
            let org = OrgId::new(req.organisation_id)?;
            let record = directory.get(&org)?.ok_or_else(|| {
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

pub async fn list(
    State(directory): State<Arc<OrganisationDirectory>>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        LIST,
        directory,
        request,
        |directory, _auth, _req: ListOrganisationsRequest| async move {
            let organisations = directory.list()?.into_iter().map(project).collect();
            Ok((ListOrganisationsResponse { organisations }, None))
        },
    )
    .await
}

pub async fn suspend(
    State(directory): State<Arc<OrganisationDirectory>>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        SUSPEND,
        directory,
        request,
        |directory, auth, req: SuspendOrganisationRequest| async move {
            let org = OrgId::new(req.organisation_id)?;
            let record =
                directory.transition(&org, OrganisationState::Suspended, &auth.principal_id)?;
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
