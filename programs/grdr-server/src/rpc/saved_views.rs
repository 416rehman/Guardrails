// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `SavedViewService`: named Activity searches a person keeps, private or shared with the
//! organisation.

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;
use jiff::Timestamp;
use uuid::Uuid;

use grdr_model::activity::{CODE_ACTIVITY_INVALID_FIELD, CODE_ACTIVITY_TOO_LARGE};
use grdr_model::error::CODE_NOT_FOUND;
use grdr_model::{CodedError, IdentityMode};
use grdr_proto::api::activity::{
    CreateSavedViewRequest, CreateSavedViewResponse, DeleteSavedViewRequest,
    DeleteSavedViewResponse, ListSavedViewsRequest, ListSavedViewsResponse, SavedView,
    SavedViewVisibility, UpdateSavedViewRequest, UpdateSavedViewResponse,
};
use grdr_proto::common::CollectionKind;

use crate::aip::filter::{FilterRecord, FilterValue};
use crate::aip::pagination::{KeysetItem, OrderSpec, SortKeyValue};
use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::rpc::{CollectionPageSpec, PageBinding, PageParams, page_collection_bound, run_rpc_ctx};
use crate::store::AppState;
use crate::store::kv::{Expect, Versioned};

const NAMESPACE: &str = "activity_saved_views";
const AUDIT_KIND: &str = "activity.saved_view";
const ID_PREFIX: &str = "svw_";
const ID_HEX_LEN: usize = 32;
const VIEW_SORT: &[&str] = &["name"];
const VIEW_DEFAULT_ORDER: OrderSpec = OrderSpec {
    field: "name",
    desc: false,
};

/// Views are listed by name only; nothing filters them but `route_id`.
impl FilterRecord for SavedView {
    fn field_value(&self, _field: &str) -> Option<FilterValue> {
        None
    }
}

impl KeysetItem for SavedView {
    fn item_id(&self) -> &str {
        &self.id
    }

    fn sort_key(&self, _field: &str) -> SortKeyValue {
        SortKeyValue::Text(self.name.clone())
    }
}

/// The organisation part of a view's key is a digest, so no organisation id can reach into
/// another's key range, and every key under one organisation shares the prefix `key(tenant, "")`.
fn key(tenant: &str, id: &str) -> String {
    format!("{}/{id}", grdr_crypto::sha256_hex(tenant.as_bytes()))
}

/// A view id is the one the server assigned: `svw_` and 32 lowercase hex digits.
fn valid_id(id: &str) -> Result<&str, ApiError> {
    let well_formed = id.strip_prefix(ID_PREFIX).is_some_and(|hex| {
        hex.len() == ID_HEX_LEN
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if well_formed {
        Ok(id)
    } else {
        Err(invalid(
            CODE_ACTIVITY_INVALID_FIELD,
            "That is not a saved view id.".into(),
            "Send the `id` that ListSavedViews returned.",
        ))
    }
}

fn visible_to(view: &SavedView, auth: &AuthContext) -> bool {
    view.owner == auth.principal_id || view.visibility == SavedViewVisibility::Organisation
}

fn not_found(id: &str) -> ApiError {
    ApiError::from_coded(CodedError::new(
        CODE_NOT_FOUND,
        format!("Saved view `{id}` was not found."),
        "List saved views to pick one you own.",
    ))
}

fn invalid(code: &str, message: String, fix: &str) -> ApiError {
    ApiError::invalid_argument(code, "INVALID_ARGUMENT", message, fix)
}

/// Checks a view's text against `[activity] saved_view_text_max_chars`.
fn checked(state: &AppState, view: Option<SavedView>) -> Result<SavedView, ApiError> {
    let view = view.ok_or_else(|| {
        invalid(
            CODE_ACTIVITY_INVALID_FIELD,
            "The request carries no view.".into(),
            "Send `view`.",
        )
    })?;
    if view.name.trim().is_empty() || view.route_id.trim().is_empty() {
        return Err(invalid(
            CODE_ACTIVITY_INVALID_FIELD,
            "A saved view needs a name and the page it belongs to.".into(),
            "Send `name` and `route_id`.",
        ));
    }
    let max =
        usize::try_from(state.limits.activity.saved_view_text_max_chars).unwrap_or(usize::MAX);
    if [&view.name, &view.route_id, &view.search]
        .iter()
        .any(|text| text.chars().count() > max)
    {
        return Err(invalid(
            CODE_ACTIVITY_TOO_LARGE,
            format!("A saved view's name, page and search are each at most {max} characters."),
            "Shorten the view.",
        ));
    }
    if view
        .visibility
        .as_known()
        .unwrap_or(SavedViewVisibility::Unspecified)
        == SavedViewVisibility::Unspecified
    {
        return Err(invalid(
            CODE_ACTIVITY_INVALID_FIELD,
            "A saved view is private or shared with the organisation.".into(),
            "Send `visibility`.",
        ));
    }
    Ok(view)
}

fn tenant_views(state: &AppState, tenant: &str) -> Result<Vec<Versioned<SavedView>>, ApiError> {
    Ok(state
        .kv
        .list::<SavedView>(NAMESPACE, &key(tenant, ""))?
        .into_iter()
        .map(|(_, v)| v)
        .collect())
}

/// Reads a view the caller owns; a view they cannot see reads as not found.
fn owned(state: &AppState, auth: &AuthContext, id: &str) -> Result<Versioned<SavedView>, ApiError> {
    let id = valid_id(id)?;
    let found = state
        .kv
        .get::<SavedView>(NAMESPACE, &key(&auth.tenant_id, id))?
        .ok_or_else(|| not_found(id))?;
    if found.value.owner != auth.principal_id {
        return Err(if visible_to(&found.value, auth) {
            crate::rpc::permission_denied_err(
                "Only the person who saved a view can change it.",
                "Save your own copy of the view instead.",
            )
        } else {
            not_found(id)
        });
    }
    Ok(found)
}

/// Records a change already written, and undoes the write when the record cannot be kept, so
/// no view changes without an audit entry.
async fn audit_or_undo(
    state: &AppState,
    auth: &AuthContext,
    id: &str,
    summary: &str,
    undo: impl FnOnce() -> Result<(), ApiError>,
) -> Result<(), ApiError> {
    match state
        .audit_org_endpoint(&auth.tenant_id, AUDIT_KIND, &auth.principal_id, id, summary)
        .await
    {
        Ok(()) => {
            state.bump_revision(CollectionKind::SavedViews);
            Ok(())
        }
        Err(err) => {
            undo()?;
            Err(ApiError::from(err))
        }
    }
}

pub async fn list_saved_views(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.activity.v1alpha1.SavedViewService/ListSavedViews",
        state,
        request,
        |state, auth, req: ListSavedViewsRequest| async move {
            let _tenant = super::activity_reads::tenant_ctx(&auth)?;
            let pseudonymous = state
                .inner
                .read()
                .await
                .effective_privacy_for(&auth.tenant_id)
                .identity_mode
                == IdentityMode::Pseudonymous;
            let views: Vec<SavedView> = tenant_views(&state, &auth.tenant_id)?
                .into_iter()
                .map(|v| v.value)
                .filter(|v| visible_to(v, &auth))
                .filter(|v| req.route_id.is_empty() || v.route_id == req.route_id)
                .map(|mut v| {
                    if pseudonymous && v.owner != auth.principal_id {
                        v.owner.clear();
                    }
                    v
                })
                .collect();
            let etag_binding = format!(
                "{}|{}|{}",
                req.route_id,
                auth.principal_id,
                if pseudonymous { "pseudo" } else { "named" }
            );
            let (paged, rev) = page_collection_bound(
                &state,
                &auth,
                views,
                PageParams {
                    page_size: req.page_size,
                    page_token: &req.page_token,
                    filter: "",
                    order_by: "",
                },
                CollectionPageSpec {
                    collection: CollectionKind::SavedViews,
                    method: "ListSavedViews",
                    allowed_filters: &[],
                    allowed_sort: VIEW_SORT,
                    default_order: VIEW_DEFAULT_ORDER,
                },
                PageBinding {
                    token: &req.route_id,
                    etag: &etag_binding,
                },
            )?;
            Ok((
                ListSavedViewsResponse {
                    views: paged.items,
                    page_info: Some(paged.page_info).into(),
                    revision: Some(rev.clone()).into(),
                    ..Default::default()
                },
                Some(rev),
            ))
        },
    )
    .await
}

pub async fn create_saved_view(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.activity.v1alpha1.SavedViewService/CreateSavedView",
        state,
        request,
        |state, auth, req: CreateSavedViewRequest| async move {
            let _tenant = super::activity_reads::tenant_ctx(&auth)?;
            let view = checked(&state, req.view.into_option())?;
            let _gate = state.kv.lock().await;
            let mine = tenant_views(&state, &auth.tenant_id)?
                .iter()
                .filter(|v| v.value.owner == auth.principal_id)
                .count();
            let max =
                usize::try_from(state.limits.activity.saved_views_per_owner).unwrap_or(usize::MAX);
            if mine >= max {
                return Err(invalid(
                    CODE_ACTIVITY_TOO_LARGE,
                    format!("You already keep {max} saved views."),
                    "Delete a view you no longer use.",
                ));
            }
            let stored = SavedView {
                id: format!("svw_{}", Uuid::now_v7().simple()),
                owner: auth.principal_id.clone(),
                update_time: Timestamp::now().to_string(),
                ..view
            };
            let at = key(&auth.tenant_id, &stored.id);
            state.kv.put(NAMESPACE, &at, Expect::Absent, &stored)?;
            audit_or_undo(&state, &auth, &stored.id, "Saved an Activity view", || {
                Ok(state.kv.delete(NAMESPACE, &at)?)
            })
            .await?;
            Ok((
                CreateSavedViewResponse {
                    view: Some(stored).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn update_saved_view(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.activity.v1alpha1.SavedViewService/UpdateSavedView",
        state,
        request,
        |state, auth, req: UpdateSavedViewRequest| async move {
            let _tenant = super::activity_reads::tenant_ctx(&auth)?;
            let view = checked(&state, req.view.into_option())?;
            let _gate = state.kv.lock().await;
            let current = owned(&state, &auth, &view.id)?;
            let stored = SavedView {
                id: current.value.id.clone(),
                owner: current.value.owner.clone(),
                update_time: Timestamp::now().to_string(),
                ..view
            };
            let at = key(&auth.tenant_id, &stored.id);
            let written =
                state
                    .kv
                    .put(NAMESPACE, &at, Expect::Version(current.version), &stored)?;
            audit_or_undo(
                &state,
                &auth,
                &stored.id,
                "Changed an Activity view",
                || {
                    state
                        .kv
                        .put(NAMESPACE, &at, Expect::Version(written), &current.value)?;
                    Ok(())
                },
            )
            .await?;
            Ok((
                UpdateSavedViewResponse {
                    view: Some(stored).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn delete_saved_view(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.activity.v1alpha1.SavedViewService/DeleteSavedView",
        state,
        request,
        |state, auth, req: DeleteSavedViewRequest| async move {
            let _tenant = super::activity_reads::tenant_ctx(&auth)?;
            if req.id.is_empty() {
                return Err(invalid(
                    CODE_ACTIVITY_INVALID_FIELD,
                    "No view was named.".into(),
                    "Send `id`.",
                ));
            }
            let _gate = state.kv.lock().await;
            let current = owned(&state, &auth, &req.id)?;
            let at = key(&auth.tenant_id, &req.id);
            state.kv.delete(NAMESPACE, &at)?;
            audit_or_undo(&state, &auth, &req.id, "Deleted an Activity view", || {
                state
                    .kv
                    .put(NAMESPACE, &at, Expect::Absent, &current.value)?;
                Ok(())
            })
            .await?;
            Ok((DeleteSavedViewResponse::default(), None))
        },
    )
    .await
}
