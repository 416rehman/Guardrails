// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use grdr_model::CodedError;
use grdr_ports::operator_namespaces::OPERATOR_DISK_PURGES;
use grdr_ports::{OperatorKvRepo as _, OrgId};
use grdr_proto::api::operator_organisation::{
    CANCEL_DELETION, CREATE, CancelOrganisationDeletionRequest, CancelOrganisationDeletionResponse,
    CreateOrganisationRequest, CreateOrganisationResponse, DELETE, DeleteOrganisationRequest,
    DeleteOrganisationResponse, GET, GetOrganisationRequest, GetOrganisationResponse, LIST,
    ListOrganisationsRequest, ListOrganisationsResponse, OrganisationRecord, RESUME,
    ResumeOrganisationRequest, ResumeOrganisationResponse, SUSPEND, SuspendOrganisationRequest,
    SuspendOrganisationResponse,
};

use crate::connect_error::{ApiError, CODE_API_PAGE_TOKEN_INVALID};
use crate::rpc::run_rpc_ctx;
use crate::store::organisation::{
    BACKUP_LIMITATION, LifecycleChange, Organisation, OwnerOfRecord, single_organisation_storage,
};
use crate::store::organisation_copy::CreateOutcome;
use crate::store::{OperatorPlaneState, StorageBackend};

pub async fn create(State(state): State<OperatorPlaneState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        CREATE,
        state,
        request,
        |state, auth, req: CreateOrganisationRequest| async move {
            let _disk_guard = if matches!(&state.backend, StorageBackend::Disk(_)) {
                Some(state.disk_create_lock.lock().await)
            } else {
                None
            };
            let request_id = Some(req.request_id.trim().to_owned()).filter(|id| !id.is_empty());
            if let Some(id) = &request_id
                && let Some(existing) = state
                    .organisation_directory
                    .find_by_request_id(&auth.principal_id, id)?
            {
                return Ok((
                    CreateOrganisationResponse {
                        organisation: Some(project(existing)),
                    },
                    None,
                ));
            }
            if !state.organisation_directory.holds_many()
                && state
                    .organisation_directory
                    .has_live_embedded_organisation()?
            {
                return Err(single_organisation_storage().into());
            }
            state.organisation_directory.check_name(&req.name)?;
            let mut org = Organisation::new(
                &req.name,
                OwnerOfRecord::Customer,
                auth.principal_id.clone(),
            )?;
            org.request_id = request_id;
            if let StorageBackend::Disk(dir) = &state.backend {
                for record in state.organisation_directory.list()? {
                    if record.state == crate::store::organisation::OrganisationState::Deleted {
                        let delete_lock = state.delete_lock_for(&record.id);
                        let _del_guard = delete_lock.lock().await;
                        crate::store::organisation_purge::purge_local_files(dir, &record.id)?;
                        state.organisation_directory.put_operator_kv(
                            OPERATOR_DISK_PURGES,
                            record.id.as_str(),
                            "true",
                        )?;
                    }
                }
            }
            let outcome = state
                .audited_when(
                    "operator.organisation.created",
                    &auth.principal_id,
                    org.id.as_str(),
                    &format!("Created organisation {} ({})", org.id, org.name),
                    || {
                        let outcome = state.organisation_directory.create_idempotent(&org)?;
                        let landed = matches!(outcome, CreateOutcome::Created(_));
                        Ok((outcome, landed))
                    },
                )
                .await?;
            let org = match outcome {
                CreateOutcome::Created(created) => {
                    if let StorageBackend::Disk(dir) = &state.backend
                        && let Err(err) = clear_disk_deletion_tombstones(dir)
                    {
                        tracing::warn!(
                            organisation = %created.id,
                            code = %err.code,
                            message = %err.message,
                            "Stale disk deletion tombstones were not cleared after organisation creation"
                        );
                    }
                    if let Err(err) = state.org_lifecycle_tx.send(created.id.clone()) {
                        tracing::debug!(
                            org = %err.0,
                            "No active lifecycle subscriber for created organisation"
                        );
                    }
                    created
                }
                CreateOutcome::Existing(existing) => existing,
            };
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
        |state, _auth, req: ListOrganisationsRequest| async move {
            let rest = &state.limits.server.rest;
            let page_size = usize::try_from(req.page_size)
                .ok()
                .filter(|size| *size > 0)
                .unwrap_or(usize::try_from(rest.page_size_default).unwrap_or(usize::MAX))
                .min(usize::try_from(rest.page_size_max).unwrap_or(usize::MAX));
            let after = decode_page_token(&req.page_token)?;
            let mut records = state
                .organisation_directory
                .list_page(after.as_ref(), page_size)?;
            let next_page_token = if records.len() > page_size {
                records.truncate(page_size);
                records
                    .last()
                    .map(|org| URL_SAFE_NO_PAD.encode(org.id.as_str()))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            Ok((
                ListOrganisationsResponse {
                    organisations: records.into_iter().map(project).collect(),
                    next_page_token,
                },
                None,
            ))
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
            let record = state
                .change_organisation(
                    &org,
                    LifecycleChange::Suspend,
                    &auth.principal_id,
                    "operator.organisation.suspended",
                    |_| format!("Suspended organisation {org}"),
                )
                .await?;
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

pub async fn resume(State(state): State<OperatorPlaneState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        RESUME,
        state,
        request,
        |state, auth, req: ResumeOrganisationRequest| async move {
            let org = OrgId::new(req.organisation_id)?;
            let record = state
                .change_organisation(
                    &org,
                    LifecycleChange::Resume,
                    &auth.principal_id,
                    "operator.organisation.resumed",
                    |_| format!("Resumed organisation {org}"),
                )
                .await?;
            Ok((
                ResumeOrganisationResponse {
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
                .request_deletion(&req.organisation_id, &req.confirmation, &auth.principal_id)
                .await?;
            Ok((
                DeleteOrganisationResponse {
                    organisation: Some(project(record)),
                    retention_notice: BACKUP_LIMITATION.to_owned(),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn cancel_deletion(
    State(state): State<OperatorPlaneState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        CANCEL_DELETION,
        state,
        request,
        |state, auth, req: CancelOrganisationDeletionRequest| async move {
            let record = state
                .cancel_deletion(&req.organisation_id, &auth.principal_id)
                .await?;
            Ok((
                CancelOrganisationDeletionResponse {
                    organisation: Some(project(record)),
                },
                None,
            ))
        },
    )
    .await
}

fn decode_page_token(token: &str) -> Result<Option<OrgId>, ApiError> {
    if token.is_empty() {
        return Ok(None);
    }
    URL_SAFE_NO_PAD
        .decode(token)
        .ok()
        .and_then(|raw| String::from_utf8(raw).ok())
        .and_then(|raw| OrgId::new(raw).ok())
        .map(Some)
        .ok_or_else(|| {
            ApiError::invalid_argument(
                CODE_API_PAGE_TOKEN_INVALID,
                "PAGE_TOKEN_INVALID",
                "The page token is not one this server issued.",
                "Restart the listing from an empty page_token.",
            )
        })
}

fn project(org: Organisation) -> OrganisationRecord {
    let (shred_after, deletion_requested_by) = org
        .deletion
        .as_ref()
        .map(|pending| {
            (
                pending.shred_after.to_string(),
                pending.requested_by.clone(),
            )
        })
        .unwrap_or_default();
    let deletion_proposed_by = org
        .deletion_proposal
        .as_ref()
        .map(|proposal| proposal.proposed_by.clone())
        .unwrap_or_default();
    OrganisationRecord {
        organisation_id: org.id.to_string(),
        name: org.name,
        state: org.state as i32,
        owner_of_record: match org.owner {
            OwnerOfRecord::Customer => "customer".into(),
        },
        created_by: org.created_by,
        created_at: org.created_at.to_string(),
        shred_after,
        deletion_requested_by,
        deletion_proposed_by,
    }
}

fn clear_disk_deletion_tombstones(dir: &std::path::Path) -> Result<(), CodedError> {
    let marker = dir.join(grdr_server_config::state_layout::ORGANISATION_DELETED_FILE);
    match std::fs::remove_file(&marker) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(crate::store::organisation_purge::removal_failed(
                &marker, &err,
            ));
        }
    }
    grdr_lake::LocalLakeKek::open(dir)?.clear_destroyed_marker_for_new_organisation()
}
