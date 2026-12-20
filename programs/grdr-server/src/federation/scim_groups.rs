// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use jiff::Timestamp;
use uuid::Uuid;

use crate::auth::AuthContext;

use super::runtime::update_tenant_persisted;
use super::scim_filter::{matches_scim_filter, parse_scim_filter};
use super::scim_patch_common::{ScimPatchRequest, validate_bounded_text};
use super::scim_patch_group::{apply_group_patch, normalize_group_members};
use super::scim_protocol::{
    ScimError, ScimJson, ScimJsonBody, ScimListResponse, scim_caller, scim_contract,
};
use super::scim_wire::{
    ScimGroupWire, ScimGroupWriteInput, ScimListQuery, WireView, identity_mode, paginate_cursor,
    to_scim_group_wire,
};
use super::types::{FederationState, ScimGroupMember, ScimGroupRecord, TenantFederationState};

pub async fn list_scim_groups(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Query(q): Query<ScimListQuery>,
) -> Result<ScimJson<ScimListResponse<ScimGroupWire>>, ScimError> {
    st.ensure_healthy()?;
    let ctx = scim_caller(auth.as_deref())?;
    let filter_expr = q
        .filter
        .as_deref()
        .map(|raw| parse_scim_filter("Group", raw))
        .transpose()?;
    let mode = identity_mode(&st, &ctx.tenant_id).await;
    let rt = st.runtime.read().await;
    let view = WireView::new(mode, &rt);
    let mut groups: Vec<ScimGroupWire> = rt
        .tenant(&ctx.tenant_id)
        .map(|t| {
            t.scim_groups
                .values()
                .map(|g| to_scim_group_wire(g, t, &view))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    if let Some(expr) = filter_expr.as_ref() {
        groups.retain(|g| matches_scim_filter(expr, g));
    }
    Ok(ScimJson::ok(paginate_cursor(groups, &q)?))
}

pub async fn create_scim_group(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    ScimJsonBody(req): ScimJsonBody<ScimGroupWriteInput>,
) -> Result<ScimJson<ScimGroupWire>, ScimError> {
    st.ensure_healthy()?;
    let ctx = scim_caller(auth.as_deref())?;
    let max_id_chars = st.app.limits.server.integrations.identifier_max_chars;
    let max_items = st.app.limits.server.rest.managed_resources_per_collection;
    let (display_name, external_id, members) = prepare_group_fields(req, max_id_chars)?;
    let id = format!("grp_{}", Uuid::now_v7().simple());
    let now = Timestamp::now();
    let rec = ScimGroupRecord {
        id: id.clone(),
        external_id,
        display_name,
        members,
        created_at: now,
        updated_at: now,
    };

    let mode = identity_mode(&st, &ctx.tenant_id).await;
    let mut rt = st.runtime.write().await;
    let view = WireView::new(mode, &rt);
    let wire = update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
        if tenant.scim_groups.len() >= max_items {
            return Err(ScimError::forbidden("tenant SCIM group capacity reached"));
        }
        ensure_unique_group_name(tenant, &rec.display_name, None)?;
        let wire = to_scim_group_wire(&rec, tenant, &view)?;
        tenant.scim_groups.insert(id.clone(), rec);
        Ok(wire)
    })?;
    let location = wire.meta.location.clone();
    Ok(ScimJson::created(location, wire))
}

pub async fn get_scim_group(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<ScimJson<ScimGroupWire>, ScimError> {
    st.ensure_healthy()?;
    let ctx = scim_caller(auth.as_deref())?;
    let mode = identity_mode(&st, &ctx.tenant_id).await;
    let rt = st.runtime.read().await;
    let view = WireView::new(mode, &rt);
    let tenant = rt
        .tenant(&ctx.tenant_id)
        .ok_or_else(|| ScimError::not_found("SCIM group not found"))?;
    let group = tenant
        .scim_groups
        .get(&id)
        .ok_or_else(|| ScimError::not_found("SCIM group not found"))?;
    Ok(ScimJson::ok(to_scim_group_wire(group, tenant, &view)?))
}

pub async fn put_scim_group(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
    ScimJsonBody(req): ScimJsonBody<ScimGroupWriteInput>,
) -> Result<ScimJson<ScimGroupWire>, ScimError> {
    st.ensure_healthy()?;
    let ctx = scim_caller(auth.as_deref())?;
    if req.id.as_deref().is_some_and(|body_id| body_id != id) {
        return Err(ScimError::mutability("SCIM id attribute is immutable"));
    }
    let max_id_chars = st.app.limits.server.integrations.identifier_max_chars;
    let (display_name, external_id, members) = prepare_group_fields(req, max_id_chars)?;
    let now = Timestamp::now();
    let mode = identity_mode(&st, &ctx.tenant_id).await;
    let mut rt = st.runtime.write().await;
    let view = WireView::new(mode, &rt);
    let wire = update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
        let existing = tenant
            .scim_groups
            .get(&id)
            .cloned()
            .ok_or_else(|| ScimError::not_found("SCIM group not found"))?;
        ensure_unique_group_name(tenant, &display_name, Some(&id))?;
        let updated = ScimGroupRecord {
            id: existing.id,
            external_id,
            display_name,
            members,
            created_at: existing.created_at,
            updated_at: now,
        };
        let wire = to_scim_group_wire(&updated, tenant, &view)?;
        tenant.scim_groups.insert(id.clone(), updated);
        Ok::<_, ScimError>(wire)
    })?;
    Ok(ScimJson::ok(wire))
}

pub async fn patch_scim_group(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
    ScimJsonBody(patch): ScimJsonBody<ScimPatchRequest>,
) -> Result<ScimJson<ScimGroupWire>, ScimError> {
    st.ensure_healthy()?;
    let ctx = scim_caller(auth.as_deref())?;
    let max_id_chars = st.app.limits.server.integrations.identifier_max_chars;
    let now = Timestamp::now();
    let mode = identity_mode(&st, &ctx.tenant_id).await;
    let mut rt = st.runtime.write().await;
    let view = WireView::new(mode, &rt);
    let wire = update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
        let mut updated = tenant
            .scim_groups
            .get(&id)
            .cloned()
            .ok_or_else(|| ScimError::not_found("SCIM group not found"))?;
        apply_group_patch(&mut updated, &patch, max_id_chars)?;
        ensure_unique_group_name(tenant, &updated.display_name, Some(&id))?;
        updated.updated_at = now;
        let wire = to_scim_group_wire(&updated, tenant, &view)?;
        tenant.scim_groups.insert(id.clone(), updated);
        Ok::<_, ScimError>(wire)
    })?;
    Ok(ScimJson::ok(wire))
}

pub async fn delete_scim_group(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ScimError> {
    st.ensure_healthy()?;
    let ctx = scim_caller(auth.as_deref())?;
    let now = Timestamp::now();
    let mut rt = st.runtime.write().await;
    update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
        let removed = tenant
            .scim_groups
            .remove(&id)
            .ok_or_else(|| ScimError::not_found("SCIM group not found"))?;
        for group in tenant.scim_groups.values_mut() {
            let before = group.members.len();
            group.members.retain(|m| m.value != removed.id);
            if group.members.len() != before {
                group.updated_at = now;
            }
        }
        Ok::<_, ScimError>(())
    })?;
    Ok(StatusCode::NO_CONTENT)
}

fn prepare_group_fields(
    req: ScimGroupWriteInput,
    max_id_chars: usize,
) -> Result<(String, Option<String>, Vec<ScimGroupMember>), ScimError> {
    let contract = scim_contract()?;
    if !req.schemas.is_empty()
        && !req
            .schemas
            .iter()
            .any(|s| s == &contract.protocol.schemas.core_group)
    {
        return Err(ScimError::invalid_value(format!(
            "Group schemas must include `{}`",
            contract.protocol.schemas.core_group
        )));
    }
    let display_name = validate_bounded_text(
        &req.display_name,
        "displayName",
        max_id_chars.saturating_mul(4),
        false,
    )?;
    let external_id = match req.external_id {
        Some(raw) => {
            let clean = validate_bounded_text(&raw, "externalId", max_id_chars, true)?;
            (!clean.is_empty()).then_some(clean)
        }
        None => None,
    };
    let members = normalize_group_members(req.members, max_id_chars)?;
    Ok((display_name, external_id, members))
}

fn ensure_unique_group_name(
    tenant: &TenantFederationState,
    display_name: &str,
    exclude_id: Option<&str>,
) -> Result<(), ScimError> {
    if tenant.scim_groups.values().any(|g| {
        exclude_id != Some(g.id.as_str()) && g.display_name.eq_ignore_ascii_case(display_name)
    }) {
        return Err(ScimError::uniqueness(format!(
            "SCIM group `{display_name}` already exists"
        )));
    }
    Ok(())
}
