// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use jiff::Timestamp;
use uuid::Uuid;

use crate::auth::AuthContext;

use super::runtime::{OrphanOutcome, audit_actor, update_tenant_persisted};
use super::scim_deprovision::{
    UserLifecycle, cascade_sponsor_deprovision, record_user_lifecycle, revoke_planned,
};
use super::scim_filter::{matches_scim_filter, parse_scim_filter};
use super::scim_patch_common::{ScimPatchRequest, validate_bounded_text};
use super::scim_patch_user::{apply_user_patch, normalize_emails, validate_name_value};
use super::scim_protocol::{
    ScimError, ScimJson, ScimJsonBody, ScimListResponse, scim_caller, scim_contract,
};
use super::scim_wire::{
    ScimListQuery, ScimUserWire, ScimUserWriteInput, WireView, identity_mode, paginate_cursor,
    to_scim_user_wire,
};
use super::types::{
    FederationState, ScimEmailValue, ScimNameValue, ScimUserRecord, TenantFederationState,
};

struct PreparedUserFields {
    external_id: Option<String>,
    user_name: String,
    display_name: Option<String>,
    name: Option<ScimNameValue>,
    emails: Vec<ScimEmailValue>,
    active: bool,
}

pub async fn list_scim_users(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Query(q): Query<ScimListQuery>,
) -> Result<ScimJson<ScimListResponse<ScimUserWire>>, ScimError> {
    st.ensure_healthy()?;
    let ctx = scim_caller(auth.as_deref())?;
    let filter = q
        .filter
        .as_deref()
        .map(|raw| parse_scim_filter("User", raw))
        .transpose()?;
    let mode = identity_mode(&st, &ctx.tenant_id).await;
    let rt = st.runtime.read().await;
    let view = WireView::new(mode, &rt);
    let mut users = rt
        .tenant(&ctx.tenant_id)
        .map(|tenant| {
            tenant
                .scim_users
                .values()
                .map(|user| to_scim_user_wire(user, &view))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    if let Some(expr) = filter.as_ref() {
        users.retain(|user| matches_scim_filter(expr, user));
    }
    Ok(ScimJson::ok(paginate_cursor(users, &q)?))
}

pub async fn create_scim_user(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    ScimJsonBody(req): ScimJsonBody<ScimUserWriteInput>,
) -> Result<ScimJson<ScimUserWire>, ScimError> {
    st.ensure_healthy()?;
    let ctx = scim_caller(auth.as_deref())?;
    let max_id_chars = st.app.limits.server.integrations.identifier_max_chars;
    let max_items = st.app.limits.server.rest.managed_resources_per_collection;
    let prepared = prepare_user_fields(req, max_id_chars)?;
    let id = format!("usr_{}", Uuid::now_v7().simple());
    let now = Timestamp::now();
    let rec = ScimUserRecord {
        id: id.clone(),
        external_id: prepared.external_id,
        user_name: prepared.user_name,
        display_name: prepared.display_name,
        name: prepared.name,
        emails: prepared.emails,
        active: prepared.active,
        created_at: now,
        updated_at: now,
    };
    let mode = identity_mode(&st, &ctx.tenant_id).await;
    let mut rt = st.runtime.write().await;
    let view = WireView::new(mode, &rt);
    let wire = update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
        if tenant.scim_users.len() >= max_items {
            return Err(ScimError::forbidden("tenant SCIM user capacity reached"));
        }
        ensure_unique_user_name(tenant, &rec.user_name, None)?;
        let wire = to_scim_user_wire(&rec, &view)?;
        tenant.scim_users.insert(id.clone(), rec);
        Ok(wire)
    })?;
    drop(rt);
    st.append_audit(
        &ctx.tenant_id,
        "scim.user.provisioned",
        &audit_actor(auth.as_deref())?,
        format!("Provisioned SCIM user `{id}`"),
        id,
    )
    .await?;
    let location = wire.meta.location.clone();
    Ok(ScimJson::created(location, wire))
}

pub async fn get_scim_user(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<ScimJson<ScimUserWire>, ScimError> {
    st.ensure_healthy()?;
    let ctx = scim_caller(auth.as_deref())?;
    let mode = identity_mode(&st, &ctx.tenant_id).await;
    let rt = st.runtime.read().await;
    let view = WireView::new(mode, &rt);
    let user = rt
        .tenant(&ctx.tenant_id)
        .and_then(|tenant| tenant.scim_users.get(&id))
        .ok_or_else(|| ScimError::not_found("SCIM user not found"))?;
    Ok(ScimJson::ok(to_scim_user_wire(user, &view)?))
}

pub async fn put_scim_user(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
    ScimJsonBody(req): ScimJsonBody<ScimUserWriteInput>,
) -> Result<ScimJson<ScimUserWire>, ScimError> {
    st.ensure_healthy()?;
    let ctx = scim_caller(auth.as_deref())?;
    if req.id.as_deref().is_some_and(|body_id| body_id != id) {
        return Err(ScimError::mutability("SCIM id attribute is immutable"));
    }
    let max_id_chars = st.app.limits.server.integrations.identifier_max_chars;
    let prepared = prepare_user_fields(req, max_id_chars)?;
    let wire = update_user(&st, auth.as_deref(), ctx, &id, |existing| {
        Ok(ScimUserRecord {
            id: existing.id.clone(),
            external_id: prepared.external_id.clone(),
            user_name: prepared.user_name.clone(),
            display_name: prepared.display_name.clone(),
            name: prepared.name.clone(),
            emails: prepared.emails.clone(),
            active: prepared.active,
            created_at: existing.created_at,
            updated_at: existing.updated_at,
        })
    })
    .await?;
    Ok(ScimJson::ok(wire))
}

pub async fn patch_scim_user(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
    ScimJsonBody(patch): ScimJsonBody<ScimPatchRequest>,
) -> Result<ScimJson<ScimUserWire>, ScimError> {
    st.ensure_healthy()?;
    let ctx = scim_caller(auth.as_deref())?;
    let max_id_chars = st.app.limits.server.integrations.identifier_max_chars;
    let wire = update_user(&st, auth.as_deref(), ctx, &id, |existing| {
        let mut updated = existing.clone();
        apply_user_patch(&mut updated, &patch, max_id_chars)?;
        Ok(updated)
    })
    .await?;
    Ok(ScimJson::ok(wire))
}

pub async fn delete_scim_user(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ScimError> {
    st.ensure_healthy()?;
    let ctx = scim_caller(auth.as_deref())?;
    let now = Timestamp::now();
    let existing = {
        let rt = st.runtime.read().await;
        rt.tenant(&ctx.tenant_id)
            .and_then(|tenant| tenant.scim_users.get(&id))
            .cloned()
            .ok_or_else(|| ScimError::not_found("SCIM user not found"))?
    };
    revoke_planned(&st, &ctx.tenant_id, &existing, now).await?;
    let mut rt = st.runtime.write().await;
    let issuer_url = rt.issuer_url.clone();
    let max_ssf_events = rt.limits.federation.max_ssf_events;
    let outcome = update_tenant_persisted(&st, &mut rt, &ctx.tenant_id, |tenant| {
        let removed = tenant
            .scim_users
            .remove(&id)
            .ok_or_else(|| ScimError::not_found("SCIM user not found"))?;
        for group in tenant.scim_groups.values_mut() {
            let before = group.members.len();
            group.members.retain(|member| member.value != removed.id);
            if group.members.len() != before {
                group.updated_at = now;
            }
        }
        cascade_sponsor_deprovision(tenant, &issuer_url, max_ssf_events, &removed, now)
    })?;
    drop(rt);
    record_user_lifecycle(
        &st,
        auth.as_deref(),
        &ctx.tenant_id,
        &id,
        UserLifecycle::Deleted,
        &outcome,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Replaces a user through `change`, which runs once against a snapshot to plan any
/// deprovisioning and again against the current record under the write lock.
async fn update_user(
    st: &FederationState,
    auth: Option<&AuthContext>,
    ctx: &AuthContext,
    id: &str,
    change: impl Fn(&ScimUserRecord) -> Result<ScimUserRecord, ScimError>,
) -> Result<ScimUserWire, ScimError> {
    let now = Timestamp::now();
    let mode = identity_mode(st, &ctx.tenant_id).await;
    let planned_deactivation = {
        let rt = st.runtime.read().await;
        let existing = rt
            .tenant(&ctx.tenant_id)
            .and_then(|tenant| tenant.scim_users.get(id))
            .ok_or_else(|| ScimError::not_found("SCIM user not found"))?;
        let updated = change(existing)?;
        (existing.active && !updated.active).then(|| existing.clone())
    };
    if let Some(existing) = &planned_deactivation {
        revoke_planned(st, &ctx.tenant_id, existing, now).await?;
    }
    let mut rt = st.runtime.write().await;
    let view = WireView::new(mode, &rt);
    let issuer_url = rt.issuer_url.clone();
    let max_ssf_events = rt.limits.federation.max_ssf_events;
    let (wire, lifecycle, outcome) =
        update_tenant_persisted(st, &mut rt, &ctx.tenant_id, |tenant| {
            let existing = tenant
                .scim_users
                .get(id)
                .cloned()
                .ok_or_else(|| ScimError::not_found("SCIM user not found"))?;
            let mut updated = change(&existing)?;
            updated.updated_at = now;
            ensure_unique_user_name(tenant, &updated.user_name, Some(id))?;
            let wire = to_scim_user_wire(&updated, &view)?;
            let (lifecycle, outcome) = match (existing.active, updated.active) {
                (true, false) => (
                    Some(UserLifecycle::Deactivated),
                    cascade_sponsor_deprovision(
                        tenant,
                        &issuer_url,
                        max_ssf_events,
                        &existing,
                        now,
                    )?,
                ),
                (false, true) => (Some(UserLifecycle::Activated), OrphanOutcome::default()),
                _ => (None, OrphanOutcome::default()),
            };
            tenant.scim_users.insert(id.to_owned(), updated);
            Ok::<_, ScimError>((wire, lifecycle, outcome))
        })?;
    drop(rt);
    if let Some(lifecycle) = lifecycle {
        record_user_lifecycle(st, auth, &ctx.tenant_id, id, lifecycle, &outcome).await?;
    }
    Ok(wire)
}

fn prepare_user_fields(
    req: ScimUserWriteInput,
    max_id_chars: usize,
) -> Result<PreparedUserFields, ScimError> {
    let contract = scim_contract()?;
    if !req.schemas.is_empty()
        && !req
            .schemas
            .iter()
            .any(|s| s == &contract.protocol.schemas.core_user)
    {
        return Err(ScimError::invalid_value(format!(
            "User schemas must include `{}`",
            contract.protocol.schemas.core_user
        )));
    }
    let max_text = max_id_chars.saturating_mul(4);
    let user_name = validate_bounded_text(&req.user_name, "userName", max_text, false)?;
    let external_id = optional_text(req.external_id, "externalId", max_id_chars)?;
    let display_name = optional_text(req.display_name, "displayName", max_text)?;
    let name = req
        .name
        .map(|n| validate_name_value(n, max_id_chars))
        .transpose()?;
    let emails = normalize_emails(req.emails, max_id_chars)?;
    Ok(PreparedUserFields {
        external_id,
        user_name,
        display_name,
        name,
        emails,
        active: req.active.unwrap_or(true),
    })
}

fn optional_text(
    raw: Option<String>,
    field: &str,
    max_chars: usize,
) -> Result<Option<String>, ScimError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let clean = validate_bounded_text(&raw, field, max_chars, true)?;
    Ok((!clean.is_empty()).then_some(clean))
}

fn ensure_unique_user_name(
    tenant: &TenantFederationState,
    user_name: &str,
    exclude_id: Option<&str>,
) -> Result<(), ScimError> {
    if tenant
        .scim_users
        .values()
        .any(|u| exclude_id != Some(u.id.as_str()) && u.user_name.eq_ignore_ascii_case(user_name))
    {
        return Err(ScimError::uniqueness(format!(
            "SCIM user `{user_name}` already exists"
        )));
    }
    Ok(())
}
