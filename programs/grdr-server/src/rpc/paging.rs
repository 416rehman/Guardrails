// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! AIP-158/160 collection paging and ETag revision helpers for Connect RPCs.

use jiff::Timestamp;

use grdr_proto::common::{CollectionKind, RevisionMeta};

use crate::aip::filter::FilterFieldSpec;
use crate::aip::pagination::{
    KeysetItem, OrderSpec, PageBounds, PageContext, PagedSlice, paginate_keyset,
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
        .write_revision(&auth.tenant_id, collection)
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
