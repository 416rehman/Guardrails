// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;

use std::collections::BTreeMap;

use prost::Message;

use grdr_model::QueryRequest;
use grdr_model::activity::session_match_counts;
use grdr_model::proto_conv::{
    attempt_to_proto, query_sample_to_proto, receipt_to_proto, schema_list_to_proto,
    session_to_proto, turn_to_proto, user_intent_to_proto, user_to_proto,
};
use grdr_proto::api::activity::{
    EntitySummaryInfo, GetQueryEntitiesRequest, GetQueryEntitiesResponse, GetQuerySchemaRequest,
    GetQuerySchemaResponse, GetQueryUserIntentRequest, GetQueryUserIntentResponse,
    GetSessionRequest, GetSessionResponse, Lens, ListSessionsRequest, ListSessionsResponse,
    SampleQueryRequest, SessionMatchCount,
};
use grdr_proto::common::{CollectionKind, Coverage};

use crate::aip::collections::{SESSION_DEFAULT_ORDER, SESSION_FILTERS, SESSION_SORT};
use crate::aip::filter::{FilterExpr, parse_filter};
use crate::aip::pagination::PaginationError;
use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::rpc::activity_reads::{audit_access, read_activity_with_sessions, tenant_ctx};
use crate::rpc::{
    AuditedResponse, CollectionPageSpec, PageBinding, PageParams, page_collection_bound,
    revision_for_ctx, run_rpc_ctx, run_rpc_scoped,
};
use crate::store::AppState;

const LIST_SESSIONS: &str = "/grdr.api.activity.v1alpha1.SessionService/ListSessions";
const GET_SESSION: &str = "/grdr.api.activity.v1alpha1.SessionService/GetSession";
const SAMPLE_QUERY: &str = "/grdr.api.activity.v1alpha1.SessionService/SampleQuery";

fn filter_mentions_field(expr: &FilterExpr, target: &str) -> bool {
    match expr {
        FilterExpr::And(lhs, rhs) | FilterExpr::Or(lhs, rhs) => {
            filter_mentions_field(lhs, target) || filter_mentions_field(rhs, target)
        }
        FilterExpr::Not(inner) => filter_mentions_field(inner, target),
        FilterExpr::Compare { field, .. } => field == target,
    }
}

pub(crate) fn check_session_filter_privacy(
    identity_mode: grdr_model::IdentityMode,
    filter_text: &str,
    filter_limits: &grdr_schema::limits::FilterLimits,
) -> Result<(), ApiError> {
    if identity_mode != grdr_model::IdentityMode::Pseudonymous || filter_text.trim().is_empty() {
        return Ok(());
    }
    let Some(expr) = parse_filter(filter_text, SESSION_FILTERS, filter_limits)
        .map_err(PaginationError::InvalidFilter)?
    else {
        return Ok(());
    };
    if filter_mentions_field(&expr, "user_id") {
        return Err(ApiError::invalid_argument(
            grdr_model::activity::CODE_ACTIVITY_PERSON_REFUSED,
            "INVALID_ARGUMENT",
            "`user_id` cannot be filtered while the organisation shows people as pseudonyms.",
            "Filter on another session field instead.",
        ));
    }
    Ok(())
}

pub async fn list_sessions(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_scoped(
        LIST_SESSIONS,
        state,
        request,
        |state, auth, req: ListSessionsRequest| async move {
            let tenant = tenant_ctx(&auth)?;
            let identity_mode = state
                .inner
                .read()
                .await
                .effective_privacy_for(&auth.tenant_id)
                .identity_mode;
            check_session_filter_privacy(identity_mode, &req.filter, &state.limits.filter)?;
            let (sessions, lens) = match &req.lens {
                Some(lens) => {
                    let (mut sessions, counts, coverage) =
                        session_matches(&state, &auth, lens).await?;
                    sessions.retain(|s| counts.contains_key(&s.id));
                    (sessions, Some((counts, coverage)))
                }
                None => (state.org_sessions(&tenant).await, None),
            };
            // A Lens with a relative window answers differently as time passes with no new
            // session, so the ETag follows the answer, and page tokens stay with their Lens.
            let lens_digest = req
                .lens
                .as_ref()
                .map(|l| grdr_crypto::sha256_hex(&l.encode_to_vec()))
                .unwrap_or_default();
            let answer_digest = lens
                .as_ref()
                .map(|(counts, coverage)| {
                    let mut material = coverage.encode_to_vec();
                    for (id, count) in counts {
                        material.extend_from_slice(format!("{id}\0{count}\0").as_bytes());
                    }
                    grdr_crypto::sha256_hex(&material)
                })
                .unwrap_or_default();
            let (paged, rev) = page_collection_bound(
                &state,
                &auth,
                sessions,
                PageParams {
                    page_size: req.page_size,
                    page_token: &req.page_token,
                    filter: &req.filter,
                    order_by: &req.order_by,
                },
                CollectionPageSpec {
                    collection: CollectionKind::Sessions,
                    method: "ListSessions",
                    allowed_filters: SESSION_FILTERS,
                    allowed_sort: SESSION_SORT,
                    default_order: SESSION_DEFAULT_ORDER,
                },
                PageBinding {
                    token: &lens_digest,
                    etag: &answer_digest,
                },
            )?;
            let audit_state = state.clone();
            Ok(AuditedResponse {
                response: ListSessionsResponse {
                    sessions: paged.items.iter().map(session_to_proto).collect(),
                    match_counts: lens
                        .as_ref()
                        .map(|(counts, _)| {
                            paged
                                .items
                                .iter()
                                .map(|s| SessionMatchCount {
                                    session_id: s.id.clone(),
                                    match_count: counts.get(&s.id).copied().unwrap_or(0),
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                    coverage: lens.map(|(_, coverage)| coverage),
                    page_info: Some(paged.page_info),
                    revision: Some(rev.clone()),
                },
                revision: Some(rev),
                accessed_organisation: None,
                on_audited: Some(Box::pin(async move {
                    audit_access(&audit_state, &auth, LIST_SESSIONS).await
                })),
            })
        },
    )
    .await
}

/// Sessions with events under `lens`, and how many each has (`ListSessions` with a Lens).
async fn session_matches(
    state: &AppState,
    auth: &AuthContext,
    lens: &Lens,
) -> Result<
    (
        Vec<grdr_model::SessionSummary>,
        BTreeMap<String, u64>,
        Coverage,
    ),
    ApiError,
> {
    let lens = lens.clone();
    let (sessions, (counts, coverage)) =
        read_activity_with_sessions(state, auth, move |ctx| session_match_counts(ctx, &lens))
            .await?;
    Ok((sessions, counts, coverage))
}

pub async fn get_session(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_scoped(
        GET_SESSION,
        state,
        request,
        |state, auth, req: GetSessionRequest| async move {
            let tenant = tenant_ctx(&auth)?;
            let rev = revision_for_ctx(
                &state,
                &auth,
                CollectionKind::Sessions,
                &format!("session={}", req.id),
            );
            let detail = state.org_session_detail(&tenant, &req.id).await?;
            let audit_state = state.clone();
            Ok(AuditedResponse {
                response: GetSessionResponse {
                    session: Some(session_to_proto(&detail.session)),
                    attempts: detail.attempts.iter().map(attempt_to_proto).collect(),
                    receipts: detail.receipts.iter().map(receipt_to_proto).collect(),
                    turns: detail.turns.iter().map(turn_to_proto).collect(),
                    user: detail.user.as_ref().map(user_to_proto),
                    revision: Some(rev.clone()),
                },
                revision: Some(rev),
                accessed_organisation: None,
                on_audited: Some(Box::pin(async move {
                    audit_access(&audit_state, &auth, GET_SESSION).await
                })),
            })
        },
    )
    .await
}

pub async fn get_query_schema(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.activity.v1alpha1.SessionService/GetQuerySchema",
        state,
        request,
        |state, auth, _req: GetQuerySchemaRequest| async move {
            let _tenant = tenant_ctx(&auth)?;
            let schemas = state.query_schema(&auth.tenant_id, false).await;
            Ok((
                GetQuerySchemaResponse {
                    entities: schema_list_to_proto(&schemas),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn get_query_entities(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.activity.v1alpha1.SessionService/GetQueryEntities",
        state,
        request,
        |state, auth, _req: GetQueryEntitiesRequest| async move {
            let _tenant = tenant_ctx(&auth)?;
            let entities = state
                .query_entities(&auth.tenant_id, false)
                .await
                .into_iter()
                .map(|e| EntitySummaryInfo {
                    name: e.name,
                    description: e.description,
                    visible_columns: e.visible_columns,
                })
                .collect();
            Ok((GetQueryEntitiesResponse { entities }, None))
        },
    )
    .await
}

pub async fn get_query_user_intent(
    State(state): State<AppState>,
    request: Request<Body>,
) -> Response {
    run_rpc_ctx(
        "/grdr.api.activity.v1alpha1.SessionService/GetQueryUserIntent",
        state,
        request,
        |state, auth, _req: GetQueryUserIntentRequest| async move {
            let _tenant = tenant_ctx(&auth)?;
            let desc = state.query_user_intent(&auth.tenant_id, false).await;
            Ok((
                GetQueryUserIntentResponse {
                    descriptor: Some(user_intent_to_proto(&desc)),
                },
                None,
            ))
        },
    )
    .await
}

pub async fn sample_query(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_scoped(
        SAMPLE_QUERY,
        state,
        request,
        |state, auth, req: SampleQueryRequest| async move {
            let tenant = tenant_ctx(&auth)?;
            let sample = state
                .org_query_sample(
                    &tenant,
                    QueryRequest {
                        entity: req.entity,
                        columns: req.columns,
                        limit: req.limit,
                        filter_text: req.filter_text,
                    },
                    false,
                )
                .await?;
            let audit_state = state.clone();
            Ok(AuditedResponse {
                response: query_sample_to_proto(&sample),
                revision: None,
                accessed_organisation: None,
                on_audited: Some(Box::pin(async move {
                    audit_access(&audit_state, &auth, SAMPLE_QUERY).await
                })),
            })
        },
    )
    .await
}
