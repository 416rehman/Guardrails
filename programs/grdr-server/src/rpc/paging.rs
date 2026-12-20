// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! AIP-158/160 collection paging and ETag revision helpers for Connect RPCs.

use jiff::Timestamp;

use grdr_model::IdentityMode;
use grdr_proto::common::{CollectionKind, RevisionMeta};

use crate::aip::filter::{FilterExpr, FilterFieldSpec, parse_filter};
use crate::aip::pagination::{
    KeysetItem, OrderSpec, PageBounds, PageContext, PagedSlice, PaginationError, paginate_keyset,
};
use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::store::AppState;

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

/// Request state beyond the filter and order that a page depends on, such as a Lens.
#[derive(Debug, Clone, Copy, Default)]
pub struct PageBinding<'a> {
    /// Sealed into every page token, so a token minted under one request state is refused
    /// under another.
    pub token: &'a str,
    /// Folded into the ETag, so a cached page is never revalidated once the answer changes.
    pub etag: &'a str,
}

pub fn page_collection_ctx<T: KeysetItem + Clone>(
    state: &AppState,
    auth: &AuthContext,
    items: Vec<T>,
    params: PageParams<'_>,
    spec: CollectionPageSpec,
) -> Result<(PagedSlice<T>, RevisionMeta), ApiError> {
    page_collection_bound(state, auth, items, params, spec, PageBinding::default())
}

/// Pages a collection whose items also depend on `binding`.
pub fn page_collection_bound<T: KeysetItem + Clone>(
    state: &AppState,
    auth: &AuthContext,
    items: Vec<T>,
    params: PageParams<'_>,
    spec: CollectionPageSpec,
    binding: PageBinding<'_>,
) -> Result<(PagedSlice<T>, RevisionMeta), ApiError> {
    let hwm = state.revisions.current(spec.collection);
    let digest_seed = format!(
        "ps={}&pt={}&f={}&o={}&bt={}&be={}",
        params.page_size,
        params.page_token,
        params.filter,
        params.order_by,
        binding.token,
        binding.etag
    );
    let collection = spec.collection;
    let paged = page_at(state, auth, hwm, items, params, spec, binding.token)?;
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
    page_at(state, auth, hwm, items, params, spec, "")
}

pub fn revision_for_ctx(
    state: &AppState,
    auth: &AuthContext,
    collection: CollectionKind,
    seed: &str,
) -> RevisionMeta {
    let write_revision = state
        .write_realm(auth.plane)
        .revision(&auth.tenant_id, collection)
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

fn page_at<T: KeysetItem + Clone>(
    state: &AppState,
    auth: &AuthContext,
    hwm: u64,
    items: Vec<T>,
    params: PageParams<'_>,
    spec: CollectionPageSpec,
    binding: &str,
) -> Result<PagedSlice<T>, ApiError> {
    let ctx = PageContext {
        tenant: auth.tenant_id.as_str(),
        principal: auth.principal_id.as_str(),
        method: spec.method,
        page_size: params.page_size,
        page_bounds: PageBounds::from_limits(&state.limits.server.rest),
        page_token: params.page_token,
        filter: params.filter,
        filter_limits: &state.limits.filter,
        order_by: params.order_by,
        binding,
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

fn filter_mentions_field(expr: &FilterExpr, target: &str) -> bool {
    match expr {
        FilterExpr::And(lhs, rhs) | FilterExpr::Or(lhs, rhs) => {
            filter_mentions_field(lhs, target) || filter_mentions_field(rhs, target)
        }
        FilterExpr::Not(inner) => filter_mentions_field(inner, target),
        FilterExpr::Compare { field, .. } => field == target,
    }
}

/// Rejects filters referencing `user_id` when the organisation enforces `IdentityMode::Pseudonymous`.
pub(crate) fn check_filter_privacy(
    identity_mode: IdentityMode,
    filter_text: &str,
    allowed_filters: &[FilterFieldSpec],
    filter_limits: &grdr_schema::limits::FilterLimits,
) -> Result<(), ApiError> {
    if identity_mode != IdentityMode::Pseudonymous || filter_text.trim().is_empty() {
        return Ok(());
    }
    let Some(expr) = parse_filter(filter_text, allowed_filters, filter_limits)
        .map_err(PaginationError::InvalidFilter)?
    else {
        return Ok(());
    };
    if filter_mentions_field(&expr, "user_id") {
        return Err(ApiError::invalid_argument(
            grdr_model::activity::CODE_ACTIVITY_PERSON_REFUSED,
            "INVALID_ARGUMENT",
            "`user_id` cannot be filtered while the organisation shows people as pseudonyms.",
            "Filter on another field instead.",
        ));
    }
    Ok(())
}

/// Binds page tokens and ETags to the effective privacy mode so mode changes invalidate cursors and cached pages.
pub(crate) fn privacy_page_binding(identity_mode: IdentityMode) -> PageBinding<'static> {
    let tag = match identity_mode {
        IdentityMode::Named => "privacy=named",
        IdentityMode::Pseudonymous => "privacy=pseudonymous",
    };
    PageBinding {
        token: tag,
        etag: tag,
    }
}
